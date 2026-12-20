//! Local optical transport. The daemon only ever sees complete binary CVMSG.
use std::io::{self, IsTerminal, Write};
use std::process::Stdio;
use std::time::Duration;

use conclave_airgap::{
    AirgapError,
    qr_stream::{Decoder, Encoder, MAX_FRAGMENT_BYTES, MAX_QR_BYTES},
};
use qrcode::{EcLevel, QrCode, Version, bits::Bits, render::unicode::Dense1x2};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    signal::unix::{SignalKind, signal},
    time::{Instant, MissedTickBehavior, interval, timeout},
};

use crate::AppError;

pub trait FrameSink {
    fn display(&mut self, symbol: &str) -> Result<(), AppError>;
}

pub trait FrameSource {
    fn next_symbol(&mut self) -> Result<Option<String>, AppError>;
}

fn display_error() -> AppError {
    AppError::InvalidInput(
        "QR needs a larger, interactive ANSI terminal on stderr. Use a CVMSG file with --out PATH"
            .into(),
    )
}

// Allow a quiet zone of four modules per side, a spare column to avoid
// wrapping and one row for instructions. A normal QR has 17 + 4v modules.
fn fragment_size(cols: usize, rows: usize) -> Result<usize, AppError> {
    let width = cols
        .saturating_sub(1)
        .min(rows.saturating_sub(1).saturating_mul(2));
    let version = (width.saturating_sub(25) / 4).min(40);
    if version == 0 {
        return Err(display_error());
    }
    let capacity = Bits::new(Version::Normal(version as i16))
        .max_len(EcLevel::M)
        .map_err(|_| display_error())?;
    // Uppercase UR uses 11 bits per pair, at most 17 header bits.
    // Reserve space for the longest URI indices, CBOR and Bytewords CRC.
    let chars = (capacity - 17) / 11 * 2;
    let size = (chars.saturating_sub(80) / 2).min(MAX_FRAGMENT_BYTES);
    if size == 0 {
        return Err(display_error());
    }
    Ok(size)
}

/// Each terminal cell represents two vertically adjacent modules.
pub fn render(symbol: &str) -> Result<String, AppError> {
    let code = QrCode::new(symbol.to_ascii_uppercase()).map_err(|_| display_error())?;
    Ok(code.render::<Dense1x2>().build())
}

fn dimensions() -> Result<(usize, usize), AppError> {
    let size = rustix::termios::tcgetwinsize(io::stderr()).map_err(|_| display_error())?;
    Ok((size.ws_col.into(), size.ws_row.into()))
}

struct Terminal;

impl FrameSink for Terminal {
    fn display(&mut self, symbol: &str) -> Result<(), AppError> {
        let image = render(symbol)?;
        let (cols, rows) = dimensions()?;
        if image.lines().count() >= rows || image.lines().any(|line| line.chars().count() >= cols) {
            return Err(display_error());
        }
        write!(
            io::stderr().lock(),
            "\x1b[H\x1b[2J\x1b[30;107m{}\x1b[0m\r\nCtrl-C to stop",
            image.replace('\n', "\r\n")
        )?;
        Ok(())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = write!(io::stderr().lock(), "\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l");
    }
}

pub(crate) async fn display(bytes: &[u8]) -> Result<(), AppError> {
    if bytes.len() > MAX_QR_BYTES {
        return Err(AppError::InvalidInput(AirgapError::QrTooLarge.to_string()));
    }
    if !io::stderr().is_terminal() || std::env::var("TERM").as_deref() == Ok("dumb") {
        return Err(display_error());
    }
    let (cols, rows) = dimensions()?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminal = Terminal;
    write!(io::stderr().lock(), "\x1b[?1049h\x1b[?25l")?;
    animate(bytes, cols, rows, &mut terminal, interrupt.recv()).await
}

/// Stop display without consuming the exported batch.
pub async fn animate(
    bytes: &[u8],
    cols: usize,
    rows: usize,
    sink: &mut impl FrameSink,
    stop: impl Future,
) -> Result<(), AppError> {
    let mut encoder = Encoder::with_fragment_size(bytes, fragment_size(cols, rows)?)
        .map_err(|error| AppError::InvalidInput(error.to_string()))?;
    let mut ticks = interval(Duration::from_secs(1) / 7);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return Ok(()),
            _ = ticks.tick() => {
                let symbol = encoder.next_part()
                    .map_err(|error| AppError::InvalidInput(error.to_string()))?;
                sink.display(&symbol)?;
            }
        }
    }
}

struct Camera {
    pixels: Vec<u8>,
    decoder: quircs::Quirc,
}

impl FrameSource for Camera {
    fn next_symbol(&mut self) -> Result<Option<String>, AppError> {
        Ok(self
            .decoder
            .identify(640, 480, &self.pixels)
            .flatten()
            .filter_map(|code| code.decode().ok())
            .filter_map(|decoded| String::from_utf8(decoded.payload).ok())
            .find(|s| {
                s.get(..9)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ur:bytes/"))
            }))
    }
}

fn camera_error() -> AppError {
    AppError::InvalidInput("QR camera unavailable. Check FFmpeg, local camera and camera permissions, or import a CVMSG file".into())
}

/// Read a stream of 640×480 grayscale video. Only the bounded UR decoder
/// can release a complete, checksum-verified binary bundle.
pub async fn scan_frames(mut input: impl AsyncRead + Unpin) -> Result<Vec<u8>, AppError> {
    let mut camera = Camera {
        pixels: vec![0; 640 * 480],
        decoder: quircs::Quirc::default(),
    };
    let mut decoder = Decoder::default();
    let start = Instant::now();
    loop {
        timeout(
            Duration::from_secs(15),
            input.read_exact(&mut camera.pixels),
        )
        .await
        .map_err(|_| camera_error())?
        .map_err(|_| camera_error())?;
        let now = start.elapsed().as_millis() as u64;
        decoder.expire(now);
        if let Some(symbol) = camera.next_symbol()? {
            match decoder.push(&symbol, now) {
                Ok(Some(bytes)) => return Ok(bytes),
                Ok(None) | Err(AirgapError::InvalidQr) => {}
                Err(error) => return Err(AppError::Protocol(error.to_string())),
            }
        }
    }
}

pub(crate) async fn scan() -> Result<Vec<u8>, AppError> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut command = Command::new("ffmpeg");
    // No arbitrary input URLs, inherited report files, stdin, audio or logs.
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .args(["-nostdin", "-loglevel", "quiet"]);
    if cfg!(target_os = "macos") {
        command.args([
            "-f",
            "avfoundation",
            "-framerate",
            "30",
            "-i",
            "default:none",
        ]);
    } else if cfg!(target_os = "linux") {
        command.args(["-f", "v4l2", "-i", "/dev/video0"]);
    } else {
        return Err(camera_error());
    }
    let mut child = command
        .args([
            "-an",
            "-vf",
            "fps=14,scale=640:480:force_original_aspect_ratio=decrease,pad=640:480:(ow-iw)/2:(oh-ih)/2",
            "-pix_fmt", "gray",
            "-f", "rawvideo", "pipe:1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|_|camera_error())?;
    let pipe = child.stdout.take().ok_or_else(camera_error)?;
    let result = tokio::select! {
        biased;
        _ = interrupt.recv() => Err(AppError::InvalidInput("QR scan cancelled".into())),
        bytes = scan_frames(pipe) => bytes,
    };
    let _ = timeout(Duration::from_secs(2), child.kill()).await;
    result
}
