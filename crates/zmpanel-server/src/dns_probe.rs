//! 极简 DNS 探测客户端（UDP，超长时回退 TCP），用于 ACME DNS-01 的 TXT 生效预检。
//!
//! 公共递归解析器会缓存「记录不存在」的否定应答，刚添加的 TXT 可能要等几分钟才查得到；
//! 而 CA 是直接向域名的权威服务器查询的。所以这里先逐级向上查 NS 找到托管区域的权威
//! 服务器，再直接问权威服务器，结果与 CA 的视角一致。

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const FALLBACK_RESOLVERS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(1, 1, 1, 1),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum RData {
    A(IpAddr),
    Name(String),
    Txt(String),
    Other,
}

#[derive(Debug, Clone)]
struct Record {
    name: String,
    rtype: u16,
    data: RData,
}

#[derive(Debug, Default)]
struct Message {
    rcode: u8,
    truncated: bool,
    answers: Vec<Record>,
    additional: Vec<Record>,
}

/// TXT 生效检测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxtProbe {
    /// 所有可达的权威服务器都已返回期望值
    Visible(String),
    /// 已查到权威服务器，但还没有返回期望值
    NotVisible(String),
    /// 网络不通等原因无法判断
    Unknown(String),
}

impl TxtProbe {
    pub fn is_visible(&self) -> bool {
        matches!(self, TxtProbe::Visible(_))
    }
    pub fn detail(&self) -> &str {
        match self {
            TxtProbe::Visible(s) | TxtProbe::NotVisible(s) | TxtProbe::Unknown(s) => s,
        }
    }
}

/// 检测 `fqdn` 的 TXT 记录是否已在权威 DNS 上包含 `expected`（自动跟随最多 3 层 CNAME）。
pub fn probe_txt(fqdn: &str, expected: &str) -> TxtProbe {
    let resolvers = recursive_resolvers();
    let mut name = normalize_name(fqdn);
    for _ in 0..4 {
        let servers = match find_authoritative_servers(&name, &resolvers) {
            Ok(s) => s,
            Err(e) => return probe_via_recursive(&name, expected, &resolvers, &e),
        };
        let mut reached = 0usize;
        let mut matched = 0usize;
        let mut cname_target: Option<String> = None;
        let mut seen_values: Vec<String> = Vec::new();
        for (_, addrs) in &servers {
            let Some(msg) = addrs
                .iter()
                .find_map(|ip| query(SocketAddr::new(*ip, 53), &name, TYPE_TXT, false).ok())
            else {
                continue;
            };
            reached += 1;
            let txts = txt_values(&msg, &name);
            if txts.iter().any(|v| v == expected) {
                matched += 1;
            } else if let Some(target) = cname_of(&msg, &name) {
                cname_target = Some(target);
            }
            for v in txts {
                if !seen_values.contains(&v) {
                    seen_values.push(v);
                }
            }
        }
        if let Some(target) = cname_target.filter(|_| matched == 0) {
            name = target;
            continue;
        }
        if reached == 0 {
            return probe_via_recursive(
                &name,
                expected,
                &resolvers,
                "权威 DNS 服务器均无应答（可能本机禁止出站 UDP/TCP 53）",
            );
        }
        let summary = format!("{}/{} 台权威服务器已生效", matched, reached);
        return if matched == reached {
            TxtProbe::Visible(summary)
        } else if seen_values.is_empty() {
            TxtProbe::NotVisible(format!("{}，尚未查到任何 TXT 记录", summary))
        } else {
            TxtProbe::NotVisible(format!(
                "{}，当前解析值: {}",
                summary,
                seen_values.join(" | ")
            ))
        };
    }
    TxtProbe::Unknown("CNAME 链过长".to_string())
}

fn probe_via_recursive(
    name: &str,
    expected: &str,
    resolvers: &[SocketAddr],
    why: &str,
) -> TxtProbe {
    for r in resolvers {
        if let Ok(msg) = query(*r, name, TYPE_TXT, true) {
            let txts = all_txt_values(&msg);
            return if txts.iter().any(|v| v == expected) {
                TxtProbe::Visible(format!("递归解析器 {} 已查到（{}）", r.ip(), why))
            } else {
                TxtProbe::NotVisible(format!(
                    "递归解析器 {} 尚未查到（{}，公共解析可能有缓存延迟）",
                    r.ip(),
                    why
                ))
            };
        }
    }
    TxtProbe::Unknown(format!("无法完成 DNS 查询：{}", why))
}

/// 记录名所在的 DNS 托管区域（如 `_acme-challenge.www.example.com.cn` → `example.com.cn`），
/// 用于提示用户在控制台填写的「主机记录」。查询失败返回 `None`。
pub fn find_zone(name: &str) -> Option<String> {
    find_zone_ns(&normalize_name(name), &recursive_resolvers())
        .ok()
        .map(|(zone, _, _)| zone)
}

/// 逐级向上查 NS，返回最具体的托管区域、其 NS 名称和应答报文。
fn find_zone_ns(
    name: &str,
    resolvers: &[SocketAddr],
) -> Result<(String, Vec<String>, Message), String> {
    let labels: Vec<&str> = name.split('.').filter(|s| !s.is_empty()).collect();
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let Some(msg) = resolvers
            .iter()
            .find_map(|r| query(*r, &candidate, TYPE_NS, true).ok())
        else {
            return Err("递归 DNS 解析器无应答".to_string());
        };
        let ns_names: Vec<String> = msg
            .answers
            .iter()
            .filter(|r| r.rtype == TYPE_NS && r.name.eq_ignore_ascii_case(&candidate))
            .filter_map(|r| match &r.data {
                RData::Name(n) => Some(n.clone()),
                _ => None,
            })
            .take(4)
            .collect();
        if !ns_names.is_empty() {
            return Ok((candidate, ns_names, msg));
        }
    }
    Err(format!("未找到 {} 的托管区域（NS 记录）", name))
}

/// 返回最具体托管区域的权威服务器（名称 + 地址）。
fn find_authoritative_servers(
    name: &str,
    resolvers: &[SocketAddr],
) -> Result<Vec<(String, Vec<IpAddr>)>, String> {
    let (zone, ns_names, msg) = find_zone_ns(name, resolvers)?;
    let mut servers = Vec::new();
    for ns in ns_names {
        let mut addrs: Vec<IpAddr> = msg
            .additional
            .iter()
            .filter(|r| r.name.eq_ignore_ascii_case(&ns))
            .filter_map(|r| match r.data {
                RData::A(ip) => Some(ip),
                _ => None,
            })
            .collect();
        if addrs.is_empty() {
            for qtype in [TYPE_A, TYPE_AAAA] {
                if let Some(m) = resolvers
                    .iter()
                    .find_map(|r| query(*r, &ns, qtype, true).ok())
                {
                    addrs.extend(m.answers.iter().filter_map(|r| match r.data {
                        RData::A(ip) => Some(ip),
                        _ => None,
                    }));
                }
            }
        }
        // IPv4 优先：不少 NAT 小鸡没有 IPv6 出口
        addrs.sort_by_key(|ip| ip.is_ipv6());
        if !addrs.is_empty() {
            servers.push((ns, addrs));
        }
    }
    if servers.is_empty() {
        return Err(format!("无法解析 {} 的权威服务器地址", zone));
    }
    Ok(servers)
}

fn txt_values(msg: &Message, name: &str) -> Vec<String> {
    msg.answers
        .iter()
        .filter(|r| r.rtype == TYPE_TXT && r.name.eq_ignore_ascii_case(name))
        .filter_map(|r| match &r.data {
            RData::Txt(t) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn all_txt_values(msg: &Message) -> Vec<String> {
    msg.answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::Txt(t) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

fn cname_of(msg: &Message, name: &str) -> Option<String> {
    msg.answers.iter().find_map(|r| match &r.data {
        RData::Name(target) if r.rtype == TYPE_CNAME && r.name.eq_ignore_ascii_case(name) => {
            Some(target.clone())
        }
        _ => None,
    })
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `/etc/resolv.conf` 中的 nameserver，外加国内外公共 DNS 兜底。
fn recursive_resolvers() -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    if let Ok(txt) = std::fs::read_to_string("/etc/resolv.conf") {
        out.extend(parse_resolv_conf(&txt));
    }
    for ip in FALLBACK_RESOLVERS {
        let sa = SocketAddr::new(IpAddr::V4(ip), 53);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    out
}

fn parse_resolv_conf(txt: &str) -> Vec<SocketAddr> {
    txt.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.trim().split('%').next()?.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// 默认带 EDNS0（UDP 1232 字节），避免较大的 TXT 应答被截断后只能走 TCP；
/// 个别不支持 EDNS 的服务器返回 FORMERR 时退回普通查询。
fn query(server: SocketAddr, name: &str, qtype: u16, recursion: bool) -> Result<Message, String> {
    const FORMERR: u8 = 1;
    const NXDOMAIN: u8 = 3;
    let mut msg = query_once(server, name, qtype, recursion, true)?;
    if msg.rcode == FORMERR {
        msg = query_once(server, name, qtype, recursion, false)?;
    }
    if msg.rcode != 0 && msg.rcode != NXDOMAIN {
        return Err(format!("DNS 服务器返回错误码 {}", msg.rcode));
    }
    Ok(msg)
}

/// 发出一次查询并返回原始应答（不判断 RCODE），UDP 应答被截断时改用 TCP。
fn query_once(
    server: SocketAddr,
    name: &str,
    qtype: u16,
    recursion: bool,
    edns: bool,
) -> Result<Message, String> {
    let id = random_id();
    let packet = build_query(id, name, qtype, recursion, edns)?;
    let bind_addr: SocketAddr = if server.is_ipv6() {
        "[::]:0".parse().expect("valid addr")
    } else {
        "0.0.0.0:0".parse().expect("valid addr")
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(QUERY_TIMEOUT))
        .map_err(|e| e.to_string())?;
    sock.connect(server).map_err(|e| e.to_string())?;
    sock.send(&packet).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    let msg = loop {
        let n = sock.recv(&mut buf).map_err(|e| e.to_string())?;
        // 丢弃 ID 不匹配的迟到应答
        if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
            break parse_message(&buf[..n])?;
        }
    };
    if msg.truncated {
        return query_tcp(server, &packet, id);
    }
    Ok(msg)
}

fn query_tcp(server: SocketAddr, packet: &[u8], id: u16) -> Result<Message, String> {
    let mut stream =
        TcpStream::connect_timeout(&server, QUERY_TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(QUERY_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(QUERY_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut framed = Vec::with_capacity(packet.len() + 2);
    framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    framed.extend_from_slice(packet);
    stream.write_all(&framed).map_err(|e| e.to_string())?;
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let mut body = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    if body.len() < 2 || u16::from_be_bytes([body[0], body[1]]) != id {
        return Err("TCP 应答 ID 不匹配".to_string());
    }
    parse_message(&body)
}

fn random_id() -> u16 {
    let b = uuid::Uuid::new_v4();
    let bytes = b.as_bytes();
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn build_query(
    id: u16,
    name: &str,
    qtype: u16,
    recursion: bool,
    edns: bool,
) -> Result<Vec<u8>, String> {
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&(if recursion { 0x0100u16 } else { 0 }).to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    p.extend_from_slice(&[0, 0, 0, 0]); // AN/NS
    p.extend_from_slice(&(edns as u16).to_be_bytes()); // AR
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("非法域名: {}", name));
        }
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // IN
    if edns {
        // OPT 伪记录：根名、TYPE 41、CLASS=UDP 载荷上限、TTL=0、RDLEN=0
        p.push(0);
        p.extend_from_slice(&41u16.to_be_bytes());
        p.extend_from_slice(&1232u16.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    }
    Ok(p)
}

fn read_u16(buf: &[u8], at: usize) -> Result<u16, String> {
    buf.get(at..at + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or_else(|| "DNS 报文截断".to_string())
}

/// 读取（可能带压缩指针的）域名，返回名称和紧随其后的偏移。
fn read_name(buf: &[u8], mut at: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut end: Option<usize> = None;
    for _ in 0..128 {
        let len = *buf.get(at).ok_or("DNS 报文截断")? as usize;
        if len == 0 {
            return Ok((labels.join("."), end.unwrap_or(at + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let ptr = (read_u16(buf, at)? & 0x3FFF) as usize;
            if end.is_none() {
                end = Some(at + 2);
            }
            at = ptr;
            continue;
        }
        let label = buf.get(at + 1..at + 1 + len).ok_or("DNS 报文截断")?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += 1 + len;
    }
    Err("DNS 名称压缩指针循环".to_string())
}

fn parse_message(buf: &[u8]) -> Result<Message, String> {
    if buf.len() < 12 {
        return Err("DNS 报文过短".to_string());
    }
    let flags = read_u16(buf, 2)?;
    let qd = read_u16(buf, 4)? as usize;
    let an = read_u16(buf, 6)? as usize;
    let ns = read_u16(buf, 8)? as usize;
    let ar = read_u16(buf, 10)? as usize;
    let mut msg = Message {
        rcode: (flags & 0x000F) as u8,
        truncated: flags & 0x0200 != 0,
        ..Default::default()
    };
    let mut at = 12;
    for _ in 0..qd {
        let (_, next) = read_name(buf, at)?;
        at = next + 4;
    }
    for section in 0..3 {
        let count = [an, ns, ar][section];
        for _ in 0..count {
            let (name, next) = read_name(buf, at)?;
            let rtype = read_u16(buf, next)?;
            let rdlen = read_u16(buf, next + 8)? as usize;
            let rd_start = next + 10;
            let rdata = buf.get(rd_start..rd_start + rdlen).ok_or("DNS 报文截断")?;
            let data = match rtype {
                TYPE_A if rdlen == 4 => RData::A(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ))),
                TYPE_AAAA if rdlen == 16 => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(rdata);
                    RData::A(IpAddr::from(o))
                }
                TYPE_NS | TYPE_CNAME => RData::Name(read_name(buf, rd_start)?.0),
                TYPE_TXT => {
                    // 一条 TXT 可由多个 <len><bytes> 片段组成，按 RFC 7208 拼接
                    let mut s = Vec::new();
                    let mut i = 0;
                    while i < rdata.len() {
                        let l = rdata[i] as usize;
                        s.extend_from_slice(rdata.get(i + 1..i + 1 + l).ok_or("TXT 截断")?);
                        i += 1 + l;
                    }
                    RData::Txt(String::from_utf8_lossy(&s).to_string())
                }
                _ => RData::Other,
            };
            let rec = Record { name, rtype, data };
            match section {
                0 => msg.answers.push(rec),
                2 => msg.additional.push(rec),
                _ => {}
            }
            at = rd_start + rdlen;
        }
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_query_and_parses_compressed_answers() {
        let with_opt = build_query(1, "example.com", TYPE_TXT, true, true).unwrap();
        assert_eq!(&with_opt[10..12], &[0, 1]); // ARCOUNT=1（OPT）
        assert_eq!(
            &with_opt[with_opt.len() - 11..with_opt.len() - 7],
            &[0, 0, 41, 4]
        );
        assert_eq!(parse_message(&with_opt).unwrap().additional.len(), 1);

        let q = build_query(
            0x1234,
            "_acme-challenge.example.com",
            TYPE_TXT,
            false,
            false,
        )
        .unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0, 0]); // RD=0
        assert_eq!(q[12], 15);

        // 应答：问题 + 1 条 TXT（两个片段）+ 1 条指向问题名的 CNAME，名称用压缩指针
        let mut r = q.clone();
        r[2] = 0x84; // QR=1 AA=1
        r[7] = 2; // ANCOUNT=2
        let txt = [&[3u8][..], b"abc", &[2u8][..], b"de"].concat();
        r.extend_from_slice(&[0xC0, 12]);
        r.extend_from_slice(&TYPE_TXT.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(txt.len() as u16).to_be_bytes());
        r.extend_from_slice(&txt);
        // CNAME rdata: "x" + 指针到 "example.com"（问题名中偏移 12+16）
        let cname = [&[1u8][..], b"x", &[0xC0, 28][..]].concat();
        r.extend_from_slice(&[0xC0, 12]);
        r.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(cname.len() as u16).to_be_bytes());
        r.extend_from_slice(&cname);

        let msg = parse_message(&r).unwrap();
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].name, "_acme-challenge.example.com");
        assert_eq!(
            txt_values(&msg, "_acme-challenge.example.com"),
            vec!["abcde"]
        );
        assert_eq!(
            cname_of(&msg, "_ACME-challenge.example.com").as_deref(),
            Some("x.example.com")
        );
    }

    /// 需要外网 UDP/TCP 53：`cargo test -p zmpanel-server dns_probe -- --ignored`
    #[test]
    #[ignore]
    fn live_zone_and_txt_lookup() {
        assert_eq!(
            find_zone("_acme-challenge.www.google.com").as_deref(),
            Some("google.com")
        );
        let r = probe_txt("google.com", "definitely-not-a-real-txt-value");
        assert!(matches!(r, TxtProbe::NotVisible(_)), "{:?}", r);
        assert!(r.detail().contains("权威服务器"), "{:?}", r);
    }

    #[test]
    fn rejects_pointer_loops_and_parses_resolv_conf() {
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[0xC0, 12]);
        assert!(read_name(&buf, 12).is_err());

        let rc = "# comment\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\n";
        let parsed = parse_resolv_conf(rc);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "127.0.0.53:53".parse::<SocketAddr>().unwrap());
    }
}
