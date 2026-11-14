use crate::data::Frame;
use std::io::{self, Read, Write};
use std::net::TcpStream;

/// Длина заголовка фрейма:
/// [8 байт origin][8 байт seq][4 байта payload_len] = 20 байт.
pub(crate) const HEADER_LEN: usize = 20;

/// Верхний предел payload — защита от «злого» пира,
/// который пришлёт length = 4 GiB и заставит нас аллоцировать память.
pub(crate) const MAX_PAYLOAD: usize = 16 * 1024 * 1024; // 16 MiB

/// Читает один фрейм из сокета.
///
/// Возвращает:
/// - `Ok(Some(Frame))` — фрейм прочитан;
/// - `Ok(None)` — пир закрыл соединение (чистый EOF до заголовка);
/// - `Err(_)` — ошибка ввода-вывода или нарушение протокола.
pub(crate) fn read_frame(stream: &mut TcpStream) -> io::Result<Option<Frame>> {
    let mut header = [0u8; HEADER_LEN];
    match stream.read_exact(&mut header) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let origin = u64::from_be_bytes(header[0..8].try_into().unwrap());
    let seq = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;

    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("payload too big: {} > {}", len, MAX_PAYLOAD),
        ));
    }

    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(Some(Frame::new(origin, seq, payload)))
}

/// Пишет один фрейм в сокет.
pub(crate) fn write_frame(stream: &mut TcpStream, frame: &Frame) -> io::Result<()> {
    if frame.payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("payload too big: {} > {}", frame.payload.len(), MAX_PAYLOAD),
        ));
    }

    let mut buf = Vec::with_capacity(HEADER_LEN + frame.payload.len());
    buf.extend_from_slice(&frame.origin.to_be_bytes());
    buf.extend_from_slice(&frame.seq.to_be_bytes());
    buf.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&frame.payload);

    stream.write_all(&buf)
}

/// Hex-дамп для логов: 16 байт в строке + ASCII-колонка справа.
#[allow(dead_code)]
pub(crate) fn hexdump(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        s.push_str(&format!("{:04x}  ", i * 16));
        for b in chunk {
            s.push_str(&format!("{:02x} ", b));
        }
        for _ in chunk.len()..16 {
            s.push_str("   ");
        }
        s.push_str(" |");
        for b in chunk {
            let c = if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            };
            s.push(c);
        }
        s.push_str("|\n");
    }
    s
}

/// Парсит hex-строку (пробелы игнорируются) в байты.
#[allow(dead_code)]
pub(crate) fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("нечётная длина hex".into());
    }
    (0..clean.len() / 2)
        .map(|i| {
            u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("hex на позиции {}: {}", i * 2, e))
        })
        .collect()
}
