// SPDX-License-Identifier: LGPL-3.0-only
//! Raw CTAP frontend to the SAME caBLE transport used by InternalHybridHandler.
//! Private inherited socketpair only; no network listener or new D-Bus API.
//! Wire: u32 BE length (including type), type byte, opaque bytes.
//! Parent: C=request, X=cancel. Child: Q=QR, I=initial getInfo, R=response.

use std::{io, os::fd::FromRawFd, time::Duration};

use libwebauthn::{
    proto::ctap2::{
        Ctap2CommandCode,
        cbor::{CborRequest, CborResponse},
    },
    transport::{
        Channel, ChannelSettings, Device,
        cable::qr_code_device::{CableQrCodeDevice, QrCodeOperationHint},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
    time::timeout,
};

const MAX_MESSAGE: usize = 7609;
const DEADLINE: Duration = Duration::from_secs(120);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid hybrid bridge frame")
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let size = reader.read_u32().await? as usize;
    if !(1..=MAX_MESSAGE + 1).contains(&size) {
        return Err(invalid());
    }
    let mut data = vec![0; size];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), tag: u8, data: &[u8]) -> Result<()> {
    if data.len() > MAX_MESSAGE {
        return Err(invalid().into());
    }
    timeout(Duration::from_secs(3), async {
        writer.write_u32((data.len() + 1) as u32).await?;
        writer.write_u8(tag).await?;
        writer.write_all(data).await
    })
    .await??;
    Ok(())
}

fn request(data: &[u8]) -> Option<CborRequest> {
    let (&command, encoded_data) = data.split_first()?;
    Some(CborRequest {
        command: Ctap2CommandCode::try_from(command).ok()?,
        // No WebAuthn JSON conversion: preserve clientDataHash, PIN/UV, all CBOR.
        encoded_data: encoded_data.to_vec(),
    })
}

fn response_bytes(response: CborResponse) -> Vec<u8> {
    let mut bytes = vec![u8::from(response.status_code)];
    if let Some(data) = response.data {
        bytes.extend(data);
    }
    bytes
}

async fn exchange(channel: &mut impl Channel, data: &[u8]) -> Result<Vec<u8>> {
    let Some(request) = request(data) else {
        // Unknown commands cannot be represented by this version of libwebauthn.
        return Ok(vec![0x01]); // CTAP1_ERR_INVALID_COMMAND
    };
    channel.cbor_send(&request, DEADLINE).await?;
    Ok(response_bytes(channel.cbor_recv(DEADLINE).await?))
}

async fn session(
    writer: &mut (impl AsyncWrite + Unpin),
    incoming: &mut mpsc::Receiver<io::Result<Vec<u8>>>,
    hint: QrCodeOperationHint,
) -> Result<()> {
    let mut device = CableQrCodeDevice::new_transient(
        hint,
        crate::credential_service::hybrid::hybrid_transports(),
    )?;
    write_frame(writer, b'Q', device.qr_code.to_string().as_bytes()).await?;
    // Dropping this owned channel aborts its handshake/tunnel task, including
    // during cancellation. Do not reuse it after a timed-out CTAP transaction.
    let connect = async {
        let mut channel = device.channel(ChannelSettings::default()).await?;
        let info = exchange(&mut channel, &[0x04]).await?;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((channel, info))
    };
    let (mut channel, info) = tokio::select! {
        result = timeout(DEADLINE, connect) => result??,
        _ = incoming.recv() => return Err(invalid().into()),
    };
    if info.first() != Some(&0) {
        return Err(invalid().into());
    }
    write_frame(writer, b'I', &info).await?;
    loop {
        let frame = tokio::select! {
            frame = incoming.recv() => match frame {
                Some(frame) => frame?,
                None => return Ok(()),
            },
            // CableChannel's receive waits on cancellation-safe mpsc/watch
            // receivers. EOF, an unsolicited response, or idle timeout ends the
            // session. No polling CTAP command can disturb authenticator state.
            _ = channel.cbor_recv(Duration::from_secs(300)) => return Ok(()),
        };
        if frame.first() != Some(&b'C') || frame.len() < 2 {
            return Err(invalid().into());
        }
        let response = tokio::select! {
            result = timeout(DEADLINE, exchange(&mut channel, &frame[1..])) => result??,
            control = incoming.recv() => {
                // There is no public caBLE cancel method. Tear down the tunnel
                // so a late assertion can never satisfy a subsequent command.
                if matches!(control, Some(Ok(ref data)) if data.as_slice() == b"X") {
                    drop(channel);
                    write_frame(writer, b'R', &[0x2d]).await?;
                    return Ok(());
                }
                return Err(invalid().into());
            }
        };
        write_frame(writer, b'R', &response).await?;
    }
}

pub(crate) async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 {
        return Err(invalid().into());
    }
    let fd: i32 = args[2].parse()?;
    if fd < 3 {
        return Err(invalid().into());
    }
    let hint = match args[3].as_str() {
        "get" => QrCodeOperationHint::GetAssertionRequest,
        "create" => QrCodeOperationHint::MakeCredential,
        _ => return Err(invalid().into()),
    };
    // Internal mode: ownership of this socket fd is transferred by the launcher.
    let socket = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    socket.set_nonblocking(true)?;
    let (mut reader, mut writer) = UnixStream::from_std(socket)?.into_split();
    let (tx, mut rx) = mpsc::channel(1);
    // A dedicated reader avoids cancelling read_exact halfway through a frame
    // when a CTAP response wins select! against an incoming cancellation.
    let reader_task = tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut reader).await;
            let failed = frame.is_err();
            if tx.send(frame).await.is_err() || failed {
                break;
            }
        }
    });
    let result = session(&mut writer, &mut rx, hint).await;
    reader_task.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use libwebauthn::proto::CtapError;

    #[test]
    fn raw_requests_preserve_client_data_hash_and_all_cbor_bytes() {
        // Unknown CBOR keys/non-canonical encodings must not be normalized.
        for command in [1, 2, 4, 6, 7, 8, 9, 10, 11, 12, 13, 0x40, 0x41] {
            let mut bytes = vec![command, 0xa2, 0x02, 0x58, 0x20];
            bytes.extend(0..32);
            bytes.extend([0x18, 0x63, 0xf5]);
            assert_eq!(request(&bytes).unwrap().ctap_hid_data(), bytes);
        }
        assert!(request(&[]).is_none());
        assert!(request(&[0xff]).is_none());
    }

    #[test]
    fn response_preserves_every_status_byte_and_signed_body() {
        for status in 0..=255 {
            assert_eq!(
                response_bytes(CborResponse {
                    status_code: CtapError::from(status),
                    data: Some(vec![0xaa, 0x55]),
                }),
                vec![status, 0xaa, 0x55]
            );
        }
    }

    #[tokio::test]
    async fn socket_frames_round_trip_and_reject_unbounded_allocations() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b'C', &[0x02, 0xa0]).await.unwrap();
        assert_eq!(
            read_frame(&mut wire.as_slice()).await.unwrap(),
            b"C\x02\xa0"
        );
        for size in [0u32, 7611, u32::MAX] {
            assert!(
                read_frame(&mut size.to_be_bytes().as_slice())
                    .await
                    .is_err()
            );
        }
        assert!(
            read_frame(&mut b"\0\0\0\x03C\x02".as_slice())
                .await
                .is_err()
        );
    }
}
