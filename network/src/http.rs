//! Минимальный HTTP/1.1 listener: RPC-заглушка узла.
//! Без внешних зависимостей — запрос читается до конца заголовков,
//! на любой запрос отвечается `200 OK` с пустым телом, соединение
//! закрывается (`Connection: close`).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

/// Верхний предел запроса — защита от «злого» клиента,
/// который шлёт заголовки бесконечно.
const MAX_REQUEST: usize = 8 * 1024;

pub fn start_http_listener(addr: SocketAddr) -> io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    println!("[*] http listen {}", listener.local_addr()?);

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                thread::spawn(move || {
                    if let Err(e) = handle(s) {
                        eprintln!("http connection error: {e:?}");
                    }
                });
            }
            Err(e) => println!("http accept error: {e:?}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    match read_request(&mut stream)? {
        Some(_) => write_response(&mut stream),
        None => Ok(()), // клиент закрыл соединение, ничего не отправив
    }
}

/// Читает запрос до конца заголовков (`\r\n\r\n`).
/// Возвращает `Ok(None)`, если клиент закрыл соединение, ничего не отправив.
fn read_request(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("запрос больше {} байт", MAX_REQUEST),
            ));
        }
    }
    Ok(Some(buf))
}

fn write_response(stream: &mut TcpStream) -> io::Result<()> {
    stream.write_all(
        b"HTTP/1.1 200 OK\r\n\
          Content-Length: 0\r\n\
          Connection: close\r\n\
          \r\n",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_request_reads_until_headers_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();

        client
            .write_all(b"GET /status HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let req = read_request(&mut server).unwrap().unwrap();
        assert!(req.starts_with(b"GET /status HTTP/1.1"));
        assert!(req.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn read_request_none_on_clean_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();

        drop(client);
        assert!(read_request(&mut server).unwrap().is_none());
    }
}
