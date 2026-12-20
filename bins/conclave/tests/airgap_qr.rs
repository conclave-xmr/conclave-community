#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/airgap.rs"]
mod airgap;
use airgap::*;
use clap::Parser;
use conclave::{
    AppError, Cli,
    qr::{self, FrameSink},
};
use conclave_airgap::{
    cvmsg::{self, Bundle},
    qr_stream::{Encoder, MAX_QR_BYTES},
};
use std::{
    fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    time::Duration,
};
use tokio::time::{Instant, sleep};

fn bundle(len: usize) -> Vec<u8> {
    cvmsg::encode(
        &Bundle {
            vault_id: [7; 32],
            frames: vec![vec![0x91; len]],
        },
        false,
    )
    .unwrap()
}

// Read the actual terminal glyphs as two vertical pixels each. Include their
// quiet zone and fit the result into one synthetic grayscale video frame.
fn image(symbol: &str) -> Vec<u8> {
    let rendered = qr::render(symbol).unwrap();
    let width = rendered.lines().next().unwrap().chars().count();
    let scale = 480 / (width + 1);
    let mut pixels = vec![255; 640 * 480];
    for (row, line) in rendered.lines().enumerate() {
        for (col, ch) in line.chars().enumerate() {
            let pair = match ch {
                ' ' => [255, 255],
                '▀' => [0, 255],
                '▄' => [255, 0],
                '█' => [0, 0],
                _ => panic!("unexpected terminal glyph"),
            };
            let x = 320 - width * scale / 2 + col * scale;
            for (half, value) in pair.into_iter().enumerate() {
                let y = 240 - width * scale / 2 + (row * 2 + half) * scale;
                for line in y..y + scale {
                    pixels[line * 640 + x..line * 640 + x + scale].fill(value);
                }
            }
        }
    }
    pixels
}

#[derive(Default)]
struct Screen(Vec<Instant>, Vec<u8>);
impl FrameSink for Screen {
    fn display(&mut self, symbol: &str) -> Result<(), AppError> {
        let index = self.0.len();
        self.0.push(Instant::now());
        if index >= 4 && (index - 4) % 20 >= 3 {
            self.1.extend(image(symbol));
        }
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn qr_cli_roundtrip() {
    assert!(Cli::try_parse_from(["cv", "export", "--qr", "--peer", "1"]).is_ok());
    assert!(Cli::try_parse_from(["cv", "import", "--qr-scan"]).is_ok());
    for args in [
        vec!["cv", "export"],
        vec!["cv", "import"],
        vec!["cv", "export", "--qr", "--out", "file"],
        vec!["cv", "export", "--qr", "--armor"],
        vec!["cv", "import", "--qr-scan", "file"],
    ] {
        assert!(Cli::try_parse_from(args).is_err());
    }
    let original = bundle(1100);
    let mut screen = Screen::default();
    qr::animate(
        &original,
        80,
        40,
        &mut screen,
        sleep(Duration::from_millis(6240)),
    )
    .await
    .unwrap();
    assert_eq!(screen.0.len(), 44);
    assert_eq!(screen.0[7] - screen.0[0], Duration::from_secs(1));
    assert!(qr::scan_frames(&screen.1[..]).await.unwrap() == original);
}

#[tokio::test(start_paused = true)]
async fn qr_cancel() {
    for (payload, cols, rows) in [(bundle(10), 32, 10), (bundle(MAX_QR_BYTES), 180, 100)] {
        let mut screen = Screen::default();
        let err = qr::animate(
            &payload,
            cols,
            rows,
            &mut screen,
            sleep(Duration::from_secs(1)),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("file"));
        assert!(screen.0.is_empty());
    }
    let bytes = bundle(700);
    let mut encoder = Encoder::new(&bytes).unwrap();
    assert_eq!(encoder.fragment_count(), 1);
    assert!(
        qr::scan_frames(&image(&encoder.next_part().unwrap())[..])
            .await
            .unwrap()
            == bytes
    );

    let (reader, _writer) = tokio::io::duplex(100);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), qr::scan_frames(reader))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn qr_file_duplicate_and_partial_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let a = &tmp.path().join("a");
    let b = &tmp.path().join("b");
    let da = start(&config(a)).await;
    let db = start(&config(b)).await;
    let invite = init(a).await;
    cli(
        CV,
        b,
        &["join", "--airgap", "--alias", "B", "-"],
        invite["invite_token"].as_str(),
        0,
    )
    .await;

    // Only our synthetic camera directory is in PATH, with no camera initially.
    let error = cli(CV, b, &["import", "--qr-scan"], None, 1).await;
    assert!(error["error"]["message"].as_str().unwrap().contains("file"));
    let error = cli(CV, a, &["export", "--qr"], None, 1).await;
    assert!(error["error"]["message"].as_str().unwrap().contains("file"));
    stop_display(a).await;
    let file = tmp.path().join("batch");
    let path = file.to_str().unwrap();
    cli(CV, a, &["export", "--out", path], None, 0).await;
    let bytes = fs::read(&file).unwrap();
    let camera = b.join("ffmpeg");
    fs::write(
        &camera,
        "#!/bin/sh\nkill -INT \"$PPID\"\nexec /bin/sleep 3\n",
    )
    .unwrap();
    fs::set_permissions(&camera, fs::Permissions::from_mode(0o700)).unwrap();
    let cancelled = cli(CV, b, &["import", "--qr-scan"], None, 1).await;
    assert!(
        cancelled["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cancelled")
    );
    fs::write(&camera, "#!/bin/sh\nexec /bin/cat \"${0%/*}/frames\"\n").unwrap();
    let mut encoder = Encoder::with_fragment_size(&bytes, 64).unwrap();
    let mut video = image(&encoder.next_part().unwrap());
    let frames = b.join("frames");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&frames)
        .unwrap();
    fs::write(&frames, &video).unwrap();
    cli(CV, b, &["import", "--qr-scan"], None, 1).await;
    let status = cli(CV, b, &["status"], None, 0).await;
    assert!(status["airgap"]["last_import"].is_null());
    for _ in 1..encoder.fragment_count() {
        video.extend(image(&encoder.next_part().unwrap()));
    }
    fs::write(&frames, &video).unwrap();
    assert_eq!(cli(CV, b, &["import", path], None, 0).await["applied"], 1);
    assert_eq!(
        cli(CV, b, &["import", "--qr-scan"], None, 0).await["duplicate"],
        1
    );
    assert_eq!(
        cli(CV, a, &["status"], None, 0).await["airgap"]["peers"][0]["pending"],
        1
    );
    stop(da).await;
    stop(db).await;
}

// Exercise the real terminal branch without a physical display or a recording.
async fn stop_display(root: &std::path::Path) {
    use rustix::{
        fs::{OFlags, fcntl_setfl},
        process::{Pid, Signal, kill_process},
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::{Winsize, tcsetwinsize},
    };
    use std::{io::Read, process::Stdio};
    let fd = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&fd).unwrap();
    unlockpt(&fd).unwrap();
    let tty = fs::OpenOptions::new()
        .write(true)
        .open(ptsname(&fd, Vec::new()).unwrap().to_str().unwrap())
        .unwrap();
    tcsetwinsize(
        &tty,
        Winsize {
            ws_col: 80,
            ws_row: 40,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )
    .unwrap();
    fcntl_setfl(&fd, OFlags::NONBLOCK).unwrap();
    let mut terminal = fs::File::from(fd);
    let child = tokio::process::Command::new(CV)
        .env_clear()
        .arg("--data-dir")
        .arg(root)
        .args(["export", "--qr", "--json"])
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(tty)
        .spawn()
        .unwrap();
    let mut bytes = vec![];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&bytes).contains("Ctrl-C") {
            let mut buf = [0; 4096];
            match terminal.read(&mut buf) {
                Ok(0) => panic!("terminal closed"),
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    sleep(Duration::from_millis(10)).await
                }
                Err(_) => panic!("terminal failed"),
            }
        }
        assert!(String::from_utf8_lossy(&bytes).contains('█'));
        kill_process(
            Pid::from_raw(child.id().unwrap() as i32).unwrap(),
            Signal::INT,
        )
        .unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success());
        let meta: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(meta["frames"], 1);
        assert!(!meta.to_string().to_ascii_lowercase().contains("ur:bytes/"));
        assert!(!meta.to_string().contains(['█', '▀', '▄']));
    })
    .await
    .unwrap();
}

/// Docker only. Generate the synthetic camera stream from the actual handoff
/// and independently check that the decoder reconstructs the original file.
#[tokio::test]
#[ignore = "requires private regtest handoff in current directory"]
async fn handoff_camera() {
    use std::io::Write;
    let original = fs::read("handoff.cvmsg").unwrap();
    let mut encoder = Encoder::with_fragment_size(&original, 400).unwrap();
    let mut video = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open("frames")
        .unwrap();
    for _ in 0..encoder.fragment_count() {
        video
            .write_all(&image(&encoder.next_part().unwrap()))
            .unwrap();
    }
    drop(video);
    let frames = tokio::fs::File::open("frames").await.unwrap();
    assert!(qr::scan_frames(frames).await.unwrap() == original);
}
