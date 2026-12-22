//! Plain TCP connections, on macOS also around a running VPN (Happ, v2RayTun…), through the Wi-Fi or cable interface.
use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    time::Duration,
};

/// macOS interface of the default route that is not a VPN tunnel (utun/ipsec/ppp).
pub fn physical_interface() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let out = std::process::Command::new("netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    interface_of(&String::from_utf8_lossy(&out.stdout))
}

fn interface_of(routes: &str) -> Option<String> {
    let tunnel = |s: &str| {
        ["utun", "ipsec", "ppp", "tun"]
            .iter()
            .any(|t| s.starts_with(t))
    };
    routes.lines().find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let last = *parts.last()?;
        (parts.len() >= 4 && parts[0] == "default" && !tunnel(last)).then(|| last.to_owned())
    })
}

/// A socket that leaves through the given interface (macOS only).
pub fn bind_to(socket: &Socket, iface: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let index = nix::net::if_::if_nametoindex(iface)?;
        socket.bind_device_by_index_v4(std::num::NonZeroU32::new(index))?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (socket, iface);
        anyhow::bail!("выбор сетевого интерфейса есть только на macOS")
    }
}

pub fn addresses(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Ok((host, port)
        .to_socket_addrs()
        .with_context(|| format!("адрес {host} не найден"))?
        .collect())
}

/// Open a TCP connection; with `iface`, through that interface (IPv4).
pub fn connect(host: &str, port: u16, timeout: Duration, iface: Option<&str>) -> Result<TcpStream> {
    let mut last = anyhow::anyhow!("адрес {host} не найден");
    for addr in addresses(host, port)?
        .into_iter()
        .filter(|a| iface.is_none() || a.is_ipv4())
    {
        match connect_addr(addr, timeout, iface) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub fn connect_addr(addr: SocketAddr, timeout: Duration, iface: Option<&str>) -> Result<TcpStream> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if let Some(i) = iface {
        bind_to(&socket, i)?;
    }
    socket
        .connect_timeout(&addr.into(), timeout)
        .map_err(|e| anyhow::anyhow!("{}", io_text(&e)))?;
    Ok(socket.into())
}

/// The reason of a network failure in a few plain words.
pub fn io_text(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::TimedOut | K::WouldBlock => "нет ответа".into(),
        K::ConnectionRefused => "соединение отклонено".into(),
        K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => {
            "соединение разорвано".into()
        }
        K::HostUnreachable | K::NetworkUnreachable => "сеть недоступна".into(),
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn vpn_routes_are_skipped() {
        let out = "Destination Gateway Flags Netif Expire\ndefault link#22 UCSg utun4\ndefault 192.168.1.1 UGScIg en0\n";
        assert_eq!(super::interface_of(out).as_deref(), Some("en0"));
    }
}
