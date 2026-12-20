//! Standard UR bytes streams carrying one binary CVMSG.
//!
//! UR provides Bytewords, CRC and deterministic fountain block selection.
//! Keep a bounded basis of independent XOR equations so an endless stream
//! of redundant symbols cannot grow the decoder.

use std::{collections::HashMap, fmt};

use minicbor::bytes::ByteSlice;

use crate::{AirgapError, AirgapError::InvalidQr, cvmsg::decode_binary};

pub const MAX_QR_BYTES: usize = 256 * 1024;
pub const MAX_FRAGMENT_BYTES: usize = 800;
const MAX_MESSAGE: usize = MAX_QR_BYTES + 5; // definite CBOR byte string header
const MAX_BLOCKS: usize = 4096;
const IDLE_MS: u64 = 60_000;
// URI prefix and indices, plus two letters per byte of CBOR and Bytewords CRC.
const MAX_SYMBOL: usize = 32 + 2 * (MAX_FRAGMENT_BYTES + 32 + 4);

/// Repeats a single symbol or emits successive UR fountain parts.
pub struct Encoder(Encoding);

enum Encoding {
    Single(String),
    Fountain(ur::Encoder<'static>),
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("blocks", &self.fragment_count())
            .finish_non_exhaustive()
    }
}

impl Encoder {
    pub fn new(bytes: &[u8]) -> Result<Self, AirgapError> {
        Self::with_fragment_size(bytes, MAX_FRAGMENT_BYTES)
    }

    /// Lower the maximum source fragment length to fit a smaller display.
    pub fn with_fragment_size(bytes: &[u8], size: usize) -> Result<Self, AirgapError> {
        if bytes.len() > MAX_QR_BYTES {
            return Err(AirgapError::QrTooLarge);
        }
        decode_binary(bytes)?;
        let message = minicbor::to_vec(<&ByteSlice>::from(bytes)).map_err(|_| InvalidQr)?;
        if !(1..=MAX_FRAGMENT_BYTES).contains(&size) || message.len().div_ceil(size) > MAX_BLOCKS {
            return Err(AirgapError::QrFragmentLimit);
        }
        Ok(Self(if message.len() <= size {
            Encoding::Single(ur::encode(&message, &ur::Type::Bytes))
        } else {
            Encoding::Fountain(ur::Encoder::bytes(&message, size).map_err(|_| InvalidQr)?)
        }))
    }

    pub fn fragment_count(&self) -> usize {
        match &self.0 {
            Encoding::Single(_) => 1,
            Encoding::Fountain(encoder) => encoder.fragment_count(),
        }
    }

    pub fn next_part(&mut self) -> Result<String, AirgapError> {
        match &mut self.0 {
            Encoding::Single(symbol) => Ok(symbol.clone()),
            Encoding::Fountain(encoder) if encoder.current_index() < u32::MAX as usize => {
                encoder.next_part().map_err(|_| InvalidQr)
            }
            Encoding::Fountain(_) => Err(InvalidQr),
        }
    }
}

/// One active transfer. Only independent equations refresh its idle timer.
#[derive(Default)]
pub struct Decoder {
    active: Option<Session>,
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("progress", &self.progress())
            .finish_non_exhaustive()
    }
}

impl Decoder {
    /// Independent blocks received and total blocks required.
    pub fn progress(&self) -> Option<(usize, usize)> {
        self.active.as_ref().map(|s| (s.seen.len(), s.header.count))
    }

    /// Call between scans if the camera is idle. Also checked on every push.
    pub fn expire(&mut self, now_ms: u64) {
        if self
            .active
            .as_ref()
            .is_some_and(|s| now_ms.saturating_sub(s.last_ms) >= IDLE_MS)
        {
            self.active = None;
        }
    }

    /// Accept one scanned symbol and a monotonic millisecond timestamp.
    /// Returns bytes only after all UR and binary CVMSG checks pass.
    pub fn push(&mut self, part: &str, now_ms: u64) -> Result<Option<Vec<u8>>, AirgapError> {
        self.expire(now_ms);
        if part.len() > MAX_SYMBOL || !part.is_ascii() {
            return Err(InvalidQr);
        }
        let normalized = part.to_ascii_lowercase();
        let suffix = normalized.strip_prefix("ur:bytes/").ok_or(InvalidQr)?;
        let (_, body) = ur::decode(&normalized).map_err(|_| InvalidQr)?;
        let Some((indices, _)) = suffix.split_once('/') else {
            if body.len() > MAX_FRAGMENT_BYTES {
                return Err(InvalidQr);
            }
            if self.active.is_some() {
                return Err(AirgapError::QrSessionMismatch);
            }
            return unpack(&body).map(Some);
        };

        // Borrow and check all peer-supplied sizes before creating a session
        // or asking the UR sampler to allocate its distribution.
        let (seq, count, len, crc, data): (u32, u32, u32, u32, &ByteSlice) = decode_exact(&body)?;
        let header = Header {
            count: count as usize,
            len: len as usize,
            crc,
            width: data.len(),
        };
        if seq == 0 || indices != format!("{seq}-{count}") || !header.valid() {
            return Err(InvalidQr);
        }
        let session = self.active.get_or_insert_with(|| Session::new(header));
        if session.header != header {
            return Err(AirgapError::QrSessionMismatch);
        }
        let fingerprint = blake3::hash(&body);
        if let Some(previous) = session.seen.get(&seq) {
            return if *previous == fingerprint {
                Ok(None)
            } else {
                Err(AirgapError::QrSessionMismatch)
            };
        }
        let part: ur::fountain::Part = decode_exact(&body)?;
        if !session.insert(part.indexes(), data)? {
            return Ok(None);
        }
        session.seen.insert(seq, fingerprint);
        session.last_ms = now_ms;
        if session.seen.len() == header.count {
            return self.active.take().ok_or(InvalidQr)?.finish().map(Some);
        }
        Ok(None)
    }
}

fn decode_exact<'a, T: minicbor::Decode<'a, ()>>(bytes: &'a [u8]) -> Result<T, AirgapError> {
    let mut decoder = minicbor::Decoder::new(bytes);
    let value = decoder.decode().map_err(|_| InvalidQr)?;
    if decoder.position() != bytes.len() {
        return Err(InvalidQr);
    }
    Ok(value)
}

fn unpack(message: &[u8]) -> Result<Vec<u8>, AirgapError> {
    let bytes: &ByteSlice = decode_exact(message)?;
    if bytes.len() > MAX_QR_BYTES {
        return Err(AirgapError::QrTooLarge);
    }
    decode_binary(bytes)?;
    Ok(bytes.to_vec())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    count: usize,
    len: usize,
    crc: u32,
    width: usize,
}

impl Header {
    fn valid(self) -> bool {
        (1..=MAX_BLOCKS).contains(&self.count)
            && (1..=MAX_MESSAGE).contains(&self.len)
            && (1..=MAX_FRAGMENT_BYTES).contains(&self.width)
            && self.len.div_ceil(self.width) == self.count
            && self.len.div_ceil(self.count) == self.width
    }
}

struct Session {
    header: Header,
    last_ms: u64,
    seen: HashMap<u32, blake3::Hash>,
    rows: Vec<Option<Row>>,
}

struct Row {
    bits: Vec<u64>,
    data: Vec<u8>,
}

impl Row {
    fn pivot(&self) -> Option<usize> {
        self.bits
            .iter()
            .enumerate()
            .find_map(|(i, word)| (*word != 0).then(|| i * 64 + word.trailing_zeros() as usize))
    }
}

fn xor<T: Copy + std::ops::BitXorAssign>(dest: &mut [T], src: &[T]) {
    for (a, b) in dest.iter_mut().zip(src) {
        *a ^= *b;
    }
}

impl Session {
    fn new(header: Header) -> Self {
        Self {
            header,
            last_ms: 0,
            seen: HashMap::with_capacity(header.count),
            rows: (0..header.count).map(|_| None).collect(),
        }
    }

    // Gaussian elimination over GF(2). Each occupied slot holds a row
    // whose first nonzero coefficient is exactly that slot's index.
    fn insert(&mut self, indexes: Vec<usize>, data: &[u8]) -> Result<bool, AirgapError> {
        let mut row = Row {
            bits: vec![0; self.header.count.div_ceil(64)],
            data: data.to_vec(),
        };
        for index in indexes {
            row.bits[index / 64] |= 1 << (index % 64);
        }
        while let Some(i) = row.pivot() {
            let Some(known) = &self.rows[i] else {
                self.rows[i] = Some(row);
                return Ok(true);
            };
            xor(&mut row.bits, &known.bits);
            xor(&mut row.data, &known.data);
        }
        if row.data.iter().any(|&byte| byte != 0) {
            return Err(AirgapError::QrSessionMismatch);
        }
        Ok(false)
    }

    fn finish(self) -> Result<Vec<u8>, AirgapError> {
        let Header {
            count,
            len,
            width,
            crc,
        } = self.header;
        let mut message = vec![0; count * width];
        // Back-substitute using the already reconstructed higher blocks.
        for (i, row) in self.rows.into_iter().enumerate().rev() {
            let mut row = row.ok_or(InvalidQr)?;
            row.bits[i / 64] ^= 1 << (i % 64);
            while let Some(j) = row.pivot() {
                xor(&mut row.data, &message[j * width..(j + 1) * width]);
                row.bits[j / 64] ^= 1 << (j % 64);
            }
            message[i * width..(i + 1) * width].copy_from_slice(&row.data);
        }
        if message[len..].iter().any(|&byte| byte != 0)
            || crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&message[..len]) != crc
        {
            return Err(InvalidQr);
        }
        unpack(&message[..len])
    }
}
