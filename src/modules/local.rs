//! Local-only tools. User content never goes through the event logger.
use crate::config::Config;
use anyhow::{ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::path::Path;

const MAX_TEXT: usize = 64 * 1024;
const MAX_LOCAL_FILE: u64 = 32 * 1024 * 1024;
const MAX_SEARCH_MATCHES: usize = 200;

pub fn text_input(text: Option<String>) -> Result<String> {
    if let Some(text) = text {
        return Ok(text);
    }
    let mut buffer = String::new();
    io::stdin()
        .lock()
        .take((MAX_TEXT + 1) as u64)
        .read_to_string(&mut buffer)
        .context("could not read text")?;
    Ok(buffer)
}

pub fn codec(text: &str, decode: bool) -> Result<String> {
    codec_with(text, decode, false)
}

/// Base64 codec. With `url_safe`, use the URL-safe alphabet (`-` and `_`).
pub fn codec_with(text: &str, decode: bool, url_safe: bool) -> Result<String> {
    ensure!(text.len() <= MAX_TEXT, "input exceeds 64 KiB");
    if !decode {
        let out = if url_safe {
            URL_SAFE.encode(text.as_bytes())
        } else {
            STANDARD.encode(text.as_bytes())
        };
        return Ok(out);
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = if url_safe {
        URL_SAFE_NO_PAD
            .decode(compact.trim_end_matches('='))
            .context("invalid Base64URL")?
    } else {
        STANDARD.decode(&compact).context("invalid Base64")?
    };
    let plain = String::from_utf8(bytes).context("decoded data is not UTF-8")?;
    ensure!(
        !plain
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')),
        "unsupported control character"
    );
    Ok(plain)
}

pub fn local_path(path: &Path) -> Result<()> {
    ensure!(!path.as_os_str().is_empty(), "empty path");
    ensure!(
        !path.to_string_lossy().starts_with("//"),
        "network paths are unsupported"
    );
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            ensure!(
                matches!(prefix.kind(), Prefix::Disk(_)),
                "only local disk paths are supported"
            );
        }
    }
    Ok(())
}
pub fn hash_file(path: &Path) -> Result<String> {
    local_path(path)?;
    ensure!(
        path.symlink_metadata().is_ok_and(|m| m.is_file()),
        "choose a local regular file"
    );
    let mut file = std::fs::File::open(path).context("cannot open file")?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher).context("cannot read file")?;
    Ok(format!("{:x}", hasher.finalize()))
}
fn readable_local_file(path: &Path) -> Result<Vec<u8>> {
    local_path(path)?;
    ensure!(
        path.symlink_metadata().is_ok_and(|m| m.is_file()),
        "choose a local regular file"
    );
    ensure!(
        path.metadata().is_ok_and(|m| m.len() <= MAX_LOCAL_FILE),
        "file exceeds the 32 MiB limit"
    );
    std::fs::read(path).context("cannot read file")
}

/// Offline, case-insensitive search of one local text file.
/// Returns (match count, formatted lines with line numbers) or an error.
pub fn search_file(path: &Path, query: &str, context: usize) -> Result<(usize, Vec<String>)> {
    search_file_mode(path, query, context, false)
}

/// Same as `search_file`; with `use_regex`, the query is a regular expression
/// (case-insensitive).
pub fn search_file_mode(
    path: &Path,
    query: &str,
    context: usize,
    use_regex: bool,
) -> Result<(usize, Vec<String>)> {
    ensure!(!query.trim().is_empty(), "empty search text");
    ensure!(
        query.len() <= 256,
        "search text is too long (max 256 bytes)"
    );
    ensure!(context <= 10, "context is limited to 10 lines");
    let bytes = readable_local_file(path)?;
    ensure!(
        !bytes[..bytes.len().min(8192)].contains(&0),
        "binary file is not supported"
    );
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let matcher: Box<dyn Fn(&str) -> bool> = if use_regex {
        let re = regex::RegexBuilder::new(query)
            .case_insensitive(true)
            .build()
            .map_err(|e| anyhow::anyhow!("invalid regex: {e}"))?;
        Box::new(move |line: &str| re.is_match(line))
    } else {
        let needle = query.to_lowercase();
        Box::new(move |line: &str| line.to_lowercase().contains(&needle))
    };
    let hits: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| matcher(l))
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    let mut last_end: Option<usize> = None;
    for &hit in hits.iter().take(MAX_SEARCH_MATCHES) {
        let start = hit.saturating_sub(context);
        let end = (hit + context + 1).min(lines.len());
        if let Some(prev) = last_end {
            if start > prev {
                out.push("--".to_string());
            }
        }
        for (i, line) in lines
            .iter()
            .enumerate()
            .take(end)
            .skip(start.max(last_end.unwrap_or(0)))
        {
            let clean: String = line
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(300)
                .collect();
            out.push(format!(
                "{}{}{}",
                i + 1,
                if i == hit { ":" } else { "-" },
                clean
            ));
        }
        last_end = Some(end);
    }
    if hits.len() > MAX_SEARCH_MATCHES {
        out.push(format!(
            "-- {} more matches omitted --",
            hits.len() - MAX_SEARCH_MATCHES
        ));
    }
    Ok((hits.len(), out))
}

fn parse_ipv4_cidr(cidr: &str) -> Result<(u32, u32)> {
    let (ip_str, prefix_str) = cidr
        .trim()
        .split_once('/')
        .context("expected an IPv4 CIDR such as 192.168.1.0/24")?;
    let ip: std::net::Ipv4Addr = ip_str.parse().context("invalid IPv4 address in CIDR")?;
    let prefix: u32 = prefix_str.parse().context("invalid CIDR prefix")?;
    ensure!(prefix <= 32, "CIDR prefix must be 0-32");
    let base = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = base & mask;
    let size = 1u64 << (32 - prefix);
    let (first, last) = if prefix <= 30 {
        (network as u64 + 1, network as u64 + size - 2)
    } else {
        (network as u64, network as u64 + size - 1)
    };
    Ok((first as u32, last as u32))
}

/// Generate random IPv4 addresses for local testing. Without CIDR, avoids
/// loopback, private, link-local, multicast and reserved ranges.
pub fn generate_ips(count: usize, cidr: Option<&str>) -> Result<Vec<String>> {
    use rand::Rng;
    use std::collections::BTreeSet;
    ensure!((1..=10_000).contains(&count), "count must be 1-10000");
    let mut rng = rand::thread_rng();
    let range: Option<(u64, u64)> = match cidr {
        Some(c) => Some({
            let (first, last) = parse_ipv4_cidr(c)?;
            (first as u64, last as u64)
        }),
        None => None,
    };
    let usable = range.map(|(a, b)| b - a + 1).unwrap_or(u64::MAX);
    ensure!(
        count as u64 <= usable,
        "count exceeds the usable addresses in this CIDR ({usable})"
    );
    let mut picked = BTreeSet::new();
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let value = match range {
            Some((first, last)) => rng.gen_range(first..=last) as u32,
            None => {
                let v: u32 = rng.gen();
                let [a, b, c, _] = v.to_be_bytes();
                let reserved = a == 0
                    || a == 10
                    || a == 127
                    || a >= 224
                    || (a == 100 && (64..128).contains(&b))
                    || (a == 169 && b == 254)
                    || (a == 172 && (16..32).contains(&b))
                    || (a == 192 && b == 168)
                    || (a == 192 && b == 0 && (c == 0 || c == 2))
                    || (a == 198 && (b == 18 || b == 19))
                    || (a == 198 && b == 51 && c == 100)
                    || (a == 203 && b == 0 && c == 113);
                if reserved || !picked.insert(v) {
                    continue;
                }
                v
            }
        };
        if range.is_some() && !picked.insert(value) {
            continue;
        }
        out.push(std::net::Ipv4Addr::from(value).to_string());
    }
    Ok(out)
}

/// Generate random global unicast IPv6 addresses (2000::/3) for local testing.
pub fn generate_ipv6(count: usize) -> Result<Vec<String>> {
    use rand::Rng;
    use std::collections::BTreeSet;
    ensure!((1..=10_000).contains(&count), "count must be 1-10000");
    let mut rng = rand::thread_rng();
    let mut picked = BTreeSet::new();
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let first: u16 = 0x2000 | (rng.gen::<u16>() & 0x0fff);
        let rest: u128 = rng.gen::<u128>() & ((1u128 << 112) - 1);
        let addr = std::net::Ipv6Addr::from(((first as u128) << 112) | rest);
        if picked.insert(addr) {
            out.push(addr.to_string());
        }
    }
    Ok(out)
}

fn ascii_value(bytes: &[u8]) -> Option<String> {
    let s: String = bytes
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                ' '
            }
        })
        .collect();
    let s = s.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s.chars().take(200).collect())
    }
}

fn exif_u16(data: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn exif_u32(data: &[u8], off: usize, le: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

/// One TIFF IFD entry with a bounded value slice.
struct ExifEntry<'a> {
    tag: u16,
    typ: u16,
    count: u32,
    data: &'a [u8],
    le: bool,
    inline: [u8; 4],
}

impl<'a> ExifEntry<'a> {
    fn raw(&self) -> Option<&[u8]> {
        let size = match self.typ {
            1 | 2 | 6 | 7 => 1usize,
            3 | 8 => 2,
            4 | 9 | 11 => 4,
            5 | 10 | 12 => 8,
            _ => return None,
        };
        let total = size.checked_mul(self.count as usize)?;
        if total <= 4 {
            Some(&self.inline[..total])
        } else {
            self.data.get(..total)
        }
    }
    fn u32_value(&self) -> Option<u32> {
        let raw = self.raw()?;
        match self.typ {
            3 => exif_u16(raw, 0, self.le).map(u32::from),
            4 => exif_u32(raw, 0, self.le),
            _ => None,
        }
    }
    fn rational(&self) -> Option<f64> {
        if self.typ != 5 && self.typ != 10 {
            return None;
        }
        let raw = self.raw()?;
        let n = exif_u32(raw, 0, self.le)?;
        let d = exif_u32(raw, 4, self.le)?;
        if d == 0 {
            return None;
        }
        let (n, d) = if self.typ == 10 {
            let signed = if self.le {
                i32::from_le_bytes(n.to_le_bytes())
            } else {
                i32::from_be_bytes(n.to_be_bytes())
            };
            (signed as f64, d as f64)
        } else {
            (n as f64, d as f64)
        };
        Some(n / d)
    }
    fn rationals(&self) -> Vec<f64> {
        if self.typ != 5 && self.typ != 10 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..self.count.min(8) as usize {
            let mut single = ExifEntry {
                tag: self.tag,
                typ: self.typ,
                count: 1,
                data: &[],
                le: self.le,
                inline: [0; 4],
            };
            let raw = match self.raw() {
                Some(r) => r,
                None => return out,
            };
            if let Some(slice) = raw.get(i * 8..i * 8 + 8) {
                single.data = slice;
                single.inline[..4].copy_from_slice(&slice[..4]);
            } else {
                break;
            }
            if let Some(v) = single.rational() {
                out.push(v);
            }
        }
        out
    }
    fn ascii(&self) -> Option<String> {
        if self.typ != 2 {
            return None;
        }
        self.raw().and_then(ascii_value)
    }
}

fn parse_ifd<'a>(tiff: &'a [u8], off: usize, le: bool) -> Vec<ExifEntry<'a>> {
    let mut out = Vec::new();
    let Some(count) = exif_u16(tiff, off, le) else {
        return out;
    };
    for i in 0..count.min(128) as usize {
        let base = off + 2 + i * 12;
        let Some(tag) = exif_u16(tiff, base, le) else {
            break;
        };
        let Some(typ) = exif_u16(tiff, base + 2, le) else {
            break;
        };
        let Some(n) = exif_u32(tiff, base + 4, le) else {
            break;
        };
        let size = match typ {
            1 | 2 | 6 | 7 => 1usize,
            3 | 8 => 2,
            4 | 9 | 11 => 4,
            5 | 10 | 12 => 8,
            _ => continue,
        };
        let Some(total) = size.checked_mul(n as usize) else {
            continue;
        };
        let mut inline = [0u8; 4];
        if let Some(slot) = inline.get_mut(..4.min(tiff.len().saturating_sub(base + 8))) {
            slot.copy_from_slice(&tiff[base + 8..base + 8 + slot.len()]);
        }
        let data: &[u8] = if total <= 4 {
            &[]
        } else {
            let Some(ptr) = exif_u32(tiff, base + 8, le) else {
                continue;
            };
            match tiff.get(ptr as usize..(ptr as usize).saturating_add(total)) {
                Some(d) => d,
                None => continue,
            }
        };
        out.push(ExifEntry {
            tag,
            typ,
            count: n,
            data,
            le,
            inline,
        });
    }
    out
}

fn exif_field<'a>(ifd: &'a [ExifEntry<'a>], tag: u16) -> Option<&'a ExifEntry<'a>> {
    ifd.iter().find(|e| e.tag == tag)
}

fn parse_tiff(tiff: &[u8]) -> Result<Vec<(String, String)>> {
    ensure!(tiff.len() >= 8, "truncated EXIF header");
    let le = match &tiff[..2] {
        b"II" => true,
        b"MM" => false,
        _ => anyhow::bail!("invalid EXIF byte order"),
    };
    ensure!(
        exif_u16(tiff, 2, le) == Some(42),
        "invalid EXIF TIFF header"
    );
    let ifd0_off = exif_u32(tiff, 4, le).unwrap_or(0) as usize;
    ensure!(ifd0_off < tiff.len(), "invalid EXIF offset");
    let ifd0 = parse_ifd(tiff, ifd0_off, le);
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut push = |label: &str, value: Option<String>| {
        if let Some(v) = value {
            fields.push((label.to_string(), v));
        }
    };
    push("Make", exif_field(&ifd0, 0x010F).and_then(ExifEntry::ascii));
    push(
        "Model",
        exif_field(&ifd0, 0x0110).and_then(ExifEntry::ascii),
    );
    push(
        "Software",
        exif_field(&ifd0, 0x0131).and_then(ExifEntry::ascii),
    );
    push(
        "Orientation",
        exif_field(&ifd0, 0x0112)
            .and_then(ExifEntry::u32_value)
            .map(|v| match v {
                1 => "Normal".to_string(),
                3 => "Rotated 180°".to_string(),
                6 => "Rotated 90° CW".to_string(),
                8 => "Rotated 270° CW".to_string(),
                other => format!("Code {other}"),
            }),
    );
    push(
        "Modified",
        exif_field(&ifd0, 0x0132).and_then(ExifEntry::ascii),
    );
    let mut exif_ifd_ptr = None;
    let mut gps_ifd_ptr = None;
    for e in &ifd0 {
        if e.tag == 0x8769 {
            exif_ifd_ptr = e.u32_value();
        }
        if e.tag == 0x8825 {
            gps_ifd_ptr = e.u32_value();
        }
    }
    let exif_ifd = exif_ifd_ptr
        .map(|p| parse_ifd(tiff, p as usize, le))
        .unwrap_or_default();
    push(
        "Taken",
        exif_field(&exif_ifd, 0x9003)
            .and_then(ExifEntry::ascii)
            .or_else(|| exif_field(&ifd0, 0x0132).and_then(ExifEntry::ascii)),
    );
    if let Some(v) = exif_field(&exif_ifd, 0x829A).and_then(ExifEntry::rational) {
        if v > 0.0 {
            let text = if v < 1.0 {
                format!("1/{} s", (1.0 / v).round() as u64)
            } else {
                format!("{v:.1} s")
            };
            push("Exposure", Some(text));
        }
    }
    if let Some(v) = exif_field(&exif_ifd, 0x829D).and_then(ExifEntry::rational) {
        if v > 0.0 {
            push("Aperture", Some(format!("f/{v:.1}")));
        }
    }
    push(
        "ISO",
        exif_field(&exif_ifd, 0x8827)
            .and_then(ExifEntry::u32_value)
            .map(|v| v.to_string()),
    );
    if let Some(v) = exif_field(&exif_ifd, 0x920A).and_then(ExifEntry::rational) {
        if v > 0.0 {
            push("Focal length", Some(format!("{v:.1} mm")));
        }
    }
    push(
        "Lens",
        exif_field(&exif_ifd, 0xA434).and_then(ExifEntry::ascii),
    );
    let gps = gps_ifd_ptr
        .map(|p| parse_ifd(tiff, p as usize, le))
        .unwrap_or_default();
    if !gps.is_empty() {
        let dms = |tag: u16| -> Option<f64> {
            let vals = exif_field(&gps, tag)?.rationals();
            if vals.len() < 3 || vals[1].abs() > 60.0 || vals[2].abs() > 60.0 {
                return None;
            }
            Some(vals[0].abs() + vals[1].abs() / 60.0 + vals[2].abs() / 3600.0)
        };
        let lat_ref = exif_field(&gps, 0x0001)
            .and_then(ExifEntry::ascii)
            .unwrap_or_default();
        let lon_ref = exif_field(&gps, 0x0003)
            .and_then(ExifEntry::ascii)
            .unwrap_or_default();
        if let (Some(lat), Some(lon)) = (dms(0x0002), dms(0x0004)) {
            let lat = if lat_ref.starts_with('S') { -lat } else { lat };
            let lon = if lon_ref.starts_with('W') { -lon } else { lon };
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
                push("GPS", Some(format!("{lat:.6}, {lon:.6}")));
            }
        }
        if let Some(alt) = exif_field(&gps, 0x0006).and_then(ExifEntry::rational) {
            let below = exif_field(&gps, 0x0005)
                .and_then(ExifEntry::u32_value)
                .unwrap_or(0)
                == 1;
            push(
                "Altitude",
                Some(format!(
                    "{:.1} m{}",
                    alt.abs(),
                    if below { " below" } else { "" }
                )),
            );
        }
    }
    Ok(fields)
}

/// Read EXIF metadata from a local JPEG file. No network, no data leaves the machine.
pub fn exif(path: &Path) -> Result<Vec<String>> {
    let bytes = readable_local_file(path)?;
    ensure!(
        bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8,
        "not a JPEG image"
    );
    let mut i = 2usize;
    let mut tiff: Option<&[u8]> = None;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xFF {
            break;
        }
        let marker = bytes[i + 1];
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        ensure!(
            len >= 2 && i + 2 + len <= bytes.len(),
            "truncated JPEG segment"
        );
        let seg = &bytes[i + 4..i + 2 + len];
        if marker == 0xE1 && seg.starts_with(b"Exif\0\0") {
            tiff = Some(&seg[6..]);
            break;
        }
        i += 2 + len;
    }
    let tiff = tiff.context("no EXIF metadata in this JPEG")?;
    let fields = parse_tiff(tiff)?;
    ensure!(!fields.is_empty(), "no readable EXIF fields");
    Ok(fields
        .into_iter()
        .map(|(k, v)| format!("{k:<14}: {v}"))
        .collect())
}

/// MD5 (RFC 1321) streaming state, for file hash comparison only.
struct Md5 {
    a: u32,
    b: u32,
    c: u32,
    d: u32,
    block: [u8; 64],
    used: usize,
    total: u64,
}

impl Md5 {
    fn new() -> Self {
        Self {
            a: 0x6745_2301,
            b: 0xefcd_ab89,
            c: 0x98ba_dcfe,
            d: 0x1032_5476,
            block: [0; 64],
            used: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.used > 0 {
            let take = (64 - self.used).min(data.len());
            self.block[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == 64 {
                let block = self.block;
                self.compress(&block);
                self.used = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        const K: [u32; 64] = [
            0xd76a_a478,
            0xe8c7_b756,
            0x2420_70db,
            0xc1bd_ceee,
            0xf57c_0faf,
            0x4787_c62a,
            0xa830_4613,
            0xfd46_9501,
            0x6980_98d8,
            0x8b44_f7af,
            0xffff_5bb1,
            0x895c_d7be,
            0x6b90_1122,
            0xfd98_7193,
            0xa679_438e,
            0x49b4_0821,
            0xf61e_2562,
            0xc040_b340,
            0x265e_5a51,
            0xe9b6_c7aa,
            0xd62f_105d,
            0x0244_1453,
            0xd8a1_e681,
            0xe7d3_fbc8,
            0x21e1_cde6,
            0xc337_07d6,
            0xf4d5_0d87,
            0x455a_14ed,
            0xa9e3_e905,
            0xfcef_a3f8,
            0x676f_02d9,
            0x8d2a_4c8a,
            0xfffa_3942,
            0x8771_f681,
            0x6d9d_6122,
            0xfde5_380c,
            0xa4be_ea44,
            0x4bde_cfa9,
            0xf6bb_4b60,
            0xbebf_bc70,
            0x289b_7ec6,
            0xeaa1_27fa,
            0xd4ef_3085,
            0x0488_1d05,
            0xd9d4_d039,
            0xe6db_99e5,
            0x1fa2_7cf8,
            0xc4ac_5665,
            0xf429_2244,
            0x432a_ff97,
            0xab94_23a7,
            0xfc93_a039,
            0x655b_59c3,
            0x8f0c_cc92,
            0xffef_f47d,
            0x8584_5dd1,
            0x6fa8_7e4f,
            0xfe2c_e6e0,
            0xa301_4314,
            0x4e08_11a1,
            0xf753_7e82,
            0xbd3a_f235,
            0x2ad7_d2bb,
            0xeb86_d391,
        ];
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let j = i * 4;
            *word = u32::from_le_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (self.a, self.b, self.c, self.d);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        self.a = self.a.wrapping_add(a);
        self.b = self.b.wrapping_add(b);
        self.c = self.c.wrapping_add(c);
        self.d = self.d.wrapping_add(d);
    }

    fn finalize(mut self) -> [u8; 16] {
        let bits = self.total.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.used < 56 {
            56 - self.used
        } else {
            120 - self.used
        };
        self.update(&pad[..pad_len]);
        self.update(&bits.to_le_bytes());
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.a.to_le_bytes());
        out[4..8].copy_from_slice(&self.b.to_le_bytes());
        out[8..12].copy_from_slice(&self.c.to_le_bytes());
        out[12..16].copy_from_slice(&self.d.to_le_bytes());
        out
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Hash in-memory bytes with the requested algorithm: md5, sha1, sha256 or sha512.
pub fn hash_bytes(bytes: &[u8], algo: &str) -> Result<String> {
    match algo {
        "sha256" => Ok(format!("{:x}", Sha256::digest(bytes))),
        "sha512" => Ok(format!("{:x}", sha2::Sha512::digest(bytes))),
        "sha1" => Ok(crate::modules::leak::sha1_hex(bytes)),
        "md5" => {
            let mut md5 = Md5::new();
            md5.update(bytes);
            Ok(hex(&md5.finalize()))
        }
        other => anyhow::bail!("unknown hash algorithm: {other}"),
    }
}

/// Hash one local file with the requested algorithm: md5, sha1, sha256 or sha512.
pub fn hash_file_with(path: &Path, algo: &str) -> Result<String> {
    match algo {
        "sha256" => hash_file(path),
        "sha512" => {
            local_path(path)?;
            ensure!(
                path.symlink_metadata().is_ok_and(|m| m.is_file()),
                "choose a local regular file"
            );
            let mut file = std::fs::File::open(path).context("cannot open file")?;
            let mut hasher = sha2::Sha512::new();
            io::copy(&mut file, &mut hasher).context("cannot read file")?;
            Ok(format!("{:x}", hasher.finalize()))
        }
        "sha1" => Ok(crate::modules::leak::sha1_hex(&readable_local_file(path)?)),
        "md5" => {
            local_path(path)?;
            ensure!(
                path.symlink_metadata().is_ok_and(|m| m.is_file()),
                "choose a local regular file"
            );
            let mut file = std::fs::File::open(path).context("cannot open file")?;
            let mut md5 = Md5::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).context("cannot read file")?;
                if n == 0 {
                    break;
                }
                md5.update(&buf[..n]);
            }
            Ok(hex(&md5.finalize()))
        }
        other => anyhow::bail!("unknown hash algorithm: {other}"),
    }
}

/// All four hashes of one local file, labelled per line.
pub fn hash_file_all(path: &Path) -> Result<Vec<String>> {
    Ok(vec![
        format!("MD5    : {}", hash_file_with(path, "md5")?),
        format!("SHA-1  : {}", hash_file_with(path, "sha1")?),
        format!("SHA-256: {}", hash_file_with(path, "sha256")?),
        format!("SHA-512: {}", hash_file_with(path, "sha512")?),
    ])
}

/// Extract printable ASCII strings from a local file (bounded, offline).
pub fn extract_strings(path: &Path, min_len: usize) -> Result<Vec<String>> {
    ensure!((3..=64).contains(&min_len), "min length must be 3-64");
    let bytes = readable_local_file(path)?;
    let mut out = Vec::new();
    let mut current = String::new();
    let flush = |out: &mut Vec<String>, current: &mut String| {
        if current.chars().count() >= min_len && out.len() < 2000 {
            out.push(current.chars().take(200).collect());
        }
        current.clear();
    };
    for &b in &bytes {
        if (0x20..=0x7e).contains(&b) || b == b'\t' {
            current.push(b as char);
        } else {
            flush(&mut out, &mut current);
        }
        if out.len() >= 2000 {
            break;
        }
    }
    flush(&mut out, &mut current);
    Ok(out)
}

/// Extract UTF-16LE ASCII strings from a local file (bounded, offline).
pub fn extract_strings_wide(path: &Path, min_len: usize) -> Result<Vec<String>> {
    ensure!((3..=64).contains(&min_len), "min length must be 3-64");
    let bytes = readable_local_file(path)?;
    let mut out = Vec::new();
    let mut current = String::new();
    let flush = |out: &mut Vec<String>, current: &mut String| {
        if current.chars().count() >= min_len && out.len() < 2000 {
            out.push(current.chars().take(200).collect());
        }
        current.clear();
    };
    // Try both byte alignments: UTF-16 data can start at an odd offset.
    for start in [0usize, 1usize] {
        let mut i = start;
        while i + 1 < bytes.len() {
            let b = bytes[i];
            let hi = bytes[i + 1];
            i += 2;
            if hi == 0 && ((0x20..=0x7e).contains(&b) || b == b'\t') {
                current.push(b as char);
            } else {
                flush(&mut out, &mut current);
            }
            if out.len() >= 2000 {
                break;
            }
        }
        flush(&mut out, &mut current);
        if out.len() >= 2000 {
            break;
        }
    }
    Ok(out)
}

/// Strings from a file: narrow ASCII, plus UTF-16LE when `wide` is set.
pub fn extract_strings_with(path: &Path, min_len: usize, wide: bool) -> Result<Vec<String>> {
    let mut out = extract_strings(path, min_len)?;
    if wide {
        for s in extract_strings_wide(path, min_len)? {
            if !out.contains(&s) && out.len() < 4000 {
                out.push(s);
            }
        }
    }
    Ok(out)
}

pub fn diagnostics(cfg: &Config) -> Vec<String> {
    let state = |set: bool| if set { "configured" } else { "not configured" };
    let configured = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
    vec![
        format!("kittn {} | Local diagnostics", env!("CARGO_PKG_VERSION")),
        format!(
            "HIBP key: {} (not tested)",
            state(configured(&cfg.api.hibp_api_key))
        ),
        format!(
            "IPinfo token: {} (not tested)",
            state(configured(&cfg.api.ipinfo_token))
        ),
        format!("HTTP proxy: {}", state(configured(&cfg.net.proxy))),
        format!(
            "HTTP configuration: {}",
            if cfg.http_client().is_ok() {
                "valid locally"
            } else {
                "invalid"
            }
        ),
        format!(
            "HTTP timeout: {}s | Socket timeout: {}s",
            cfg.http_timeout().as_secs(),
            cfg.socket_timeout()
        ),
        "Cookies and redirects disabled. No network checks here.".into(),
        "Use unique passwords and enable MFA. Keep API keys out of reports.".into(),
        "Base64 is reversible. Compare file hashes with a trusted source.".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_jpeg() -> Vec<u8> {
        // Minimal little-endian TIFF with two IFD0 entries: Make inline and Software.
        let mut tiff = vec![b'I', b'I', 42, 0, 8, 0, 0, 0];
        tiff.extend_from_slice(&[2, 0]);
        // Entry 1: Make (0x010F), ASCII, 4 bytes inline "Cam\0"
        tiff.extend_from_slice(&[0x0F, 0x01, 2, 0, 4, 0, 0, 0]);
        tiff.extend_from_slice(b"Cam\0");
        // Entry 2: Software (0x0131), ASCII, 8 bytes at offset 38
        tiff.extend_from_slice(&[0x31, 0x01, 2, 0, 8, 0, 0, 0, 38, 0, 0, 0]);
        tiff.extend_from_slice(&[0, 0, 0, 0]);
        tiff.extend_from_slice(b"App1\0\0\0\0");
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let len = (tiff.len() + 8) as u16;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn temp_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "kittn-local-{}-{}-{}",
            name,
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn codec_round_trip_ignores_base64_line_breaks() {
        assert_eq!(codec("hello", false).unwrap(), "aGVsbG8=");
        assert_eq!(codec("aGVs\nbG8=\n", true).unwrap(), "hello");
        assert!(codec("***", true).is_err());
        assert_eq!(codec_with("hello", false, true).unwrap(), "aGVsbG8=");
        assert_eq!(codec_with("aGVsbG8", true, true).unwrap(), "hello");
        assert_eq!(codec_with("??>>", false, true).unwrap(), "Pz8-Pg==");
        assert_eq!(codec_with("Pz8-Pg", true, true).unwrap(), "??>>");
    }

    #[test]
    fn hash_bytes_matches_file_hash() {
        assert_eq!(
            hash_bytes(b"abc", "sha256").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_bytes(b"abc", "md5").unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert!(hash_bytes(b"abc", "nope").is_err());
    }

    #[test]
    fn exif_reads_basic_fields() {
        let path = temp_file("sample", &sample_jpeg());
        let fields = exif(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(fields.contains(&"Make          : Cam".to_string()));
        assert!(fields.contains(&"Software      : App1".to_string()));
    }

    #[test]
    fn exif_rejects_non_jpeg_and_missing_exif() {
        let bad = temp_file("bad", b"not a jpeg");
        assert!(exif(&bad).is_err());
        let _ = std::fs::remove_file(&bad);
        let empty = temp_file("noexif", &[0xFF, 0xD8, 0xFF, 0xD9]);
        assert!(exif(&empty).is_err());
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn generate_ips_respects_count_and_cidr() {
        let ips = generate_ips(2, Some("192.168.1.0/30")).unwrap();
        assert_eq!(ips.len(), 2);
        for ip in &ips {
            assert!(ip == "192.168.1.1" || ip == "192.168.1.2");
        }
        assert!(generate_ips(3, Some("192.168.1.0/30")).is_err());
        assert!(generate_ips(0, None).is_err());
        assert!(generate_ips(1, Some("bad")).is_err());
        assert!(generate_ips(5, Some("192.168.1.0/32")).is_err());
        let ips = generate_ips(20, None).unwrap();
        assert_eq!(ips.len(), 20);
        for ip in ips {
            let parsed: std::net::Ipv4Addr = ip.parse().unwrap();
            assert!(!parsed.is_private() && !parsed.is_loopback() && !parsed.is_multicast());
            assert!(!parsed.is_link_local() && !parsed.is_broadcast() && !parsed.is_unspecified());
        }
    }

    #[test]
    fn search_file_regex_mode_matches_patterns() {
        let path = temp_file(
            "search-regex.txt",
            b"alpha\nBeta value\ngamma\ndelta\nepsilon\nbeta again\n",
        );
        let (total, lines) = search_file_mode(&path, r"^beta .*$", 0, true).unwrap();
        assert_eq!(total, 2);
        assert_eq!(lines, vec!["2:Beta value", "--", "6:beta again"]);
        let (total, _) = search_file_mode(&path, r"(alpha|gamma)\b", 0, true).unwrap();
        assert_eq!(total, 2);
        assert!(search_file_mode(&path, "(unclosed", 0, true).is_err());
        let (total, _) = search_file(&path, "(unclosed", 0).unwrap();
        assert_eq!(total, 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn generate_ipv6_gives_unique_global_addresses() {
        let ips = generate_ipv6(25).unwrap();
        assert_eq!(ips.len(), 25);
        let unique: std::collections::BTreeSet<_> = ips.iter().collect();
        assert_eq!(unique.len(), 25);
        for ip in &ips {
            let parsed: std::net::Ipv6Addr = ip.parse().unwrap();
            let first = parsed.segments()[0];
            assert!((0x2000..=0x3fff).contains(&first));
        }
        assert!(generate_ipv6(0).is_err());
        assert!(generate_ipv6(10_001).is_err());
    }

    #[test]
    fn extract_strings_wide_reads_utf16le() {
        let mut bytes = b"narrow text\0".to_vec();
        for ch in "wide secret".bytes() {
            bytes.push(ch);
            bytes.push(0);
        }
        bytes.push(0);
        bytes.push(0);
        let path = temp_file("wide.bin", &bytes);
        let narrow = extract_strings(&path, 4).unwrap();
        assert!(narrow.iter().any(|s| s.contains("narrow text")));
        let wide = extract_strings_wide(&path, 4).unwrap();
        assert!(wide.iter().any(|s| s.contains("wide secret")));
        let both = extract_strings_with(&path, 4, true).unwrap();
        assert!(both.iter().any(|s| s.contains("wide secret")));
        assert!(both.iter().any(|s| s.contains("narrow text")));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn search_file_reports_line_numbers_and_context() {
        let path = temp_file(
            "search.txt",
            b"alpha\nBeta value\ngamma\ndelta\nepsilon\nbeta again\n",
        );
        let (total, lines) = search_file(&path, "beta", 1).unwrap();
        assert_eq!(total, 2);
        let joined = lines.join("\n");
        assert!(joined.contains("1-alpha"));
        assert!(joined.contains("2:Beta value"));
        assert!(joined.contains("3-gamma"));
        assert!(joined.contains("6:beta again"));
        assert!(joined.contains("--"));
        let (total, lines) = search_file(&path, "beta", 0).unwrap();
        assert_eq!(total, 2);
        assert_eq!(lines, vec!["2:Beta value", "--", "6:beta again"]);
        assert_eq!(search_file(&path, "zzz", 0).unwrap().0, 0);
        assert!(search_file(&path, " ", 0).is_err());
        assert!(search_file(&path, "beta", 11).is_err());
        let _ = std::fs::remove_file(&path);
        let binary = temp_file("binary", b"abc\0def");
        assert!(search_file(&binary, "abc", 0).is_err());
        let _ = std::fs::remove_file(&binary);
    }

    #[test]
    fn md5_matches_known_vectors() {
        let md5_hex = |data: &[u8]| {
            let mut h = Md5::new();
            h.update(data);
            hex(&h.finalize())
        };
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        // Multi-block input (80 bytes, RFC 1321 vector).
        let eighty: Vec<u8> = b"1234567890".repeat(8);
        assert_eq!(md5_hex(&eighty), "57edf4a22be3c955ac49da2e2107b67a");
    }

    #[test]
    fn hash_algorithms_match_known_vectors() {
        let path = temp_file("hash.txt", b"abc");
        assert_eq!(
            hash_file_with(&path, "md5").unwrap(),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash_file_with(&path, "sha1").unwrap(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash_file_with(&path, "sha256").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_file_with(&path, "sha512").unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(hash_file_all(&path).unwrap().len(), 4);
        assert!(hash_file_with(&path, "nope").is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn strings_extraction_is_bounded_and_ignores_short_runs() {
        let path = temp_file(
            "strings.bin",
            b"\x00hello\x00ab\x01world!\xfftoken_value\x00",
        );
        assert_eq!(
            extract_strings(&path, 4).unwrap(),
            vec!["hello", "world!", "token_value"]
        );
        assert!(extract_strings(&path, 2).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
