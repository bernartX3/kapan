//! Komut satırı ve yol çözümleme.

pub fn base_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn extension(path: &str) -> String {
    let name = base_name(path);
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Tırnakları dikkate alarak böler.
pub fn tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut any) = (false, false);
    for c in cmd.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Komutu (program, argümanlar) olarak ayırır. Tırnaksız ve boşluklu yollarda
/// Windows gibi davranır: var olan ilk uzun yolu program sayar.
pub fn split(cmd: &str, exists: &dyn Fn(&str) -> bool) -> (String, Vec<String>) {
    let cmd = cmd.trim();
    if !cmd.starts_with('"') && cmd.contains(' ') {
        let cuts = cmd.char_indices().filter(|(_, c)| *c == ' ').map(|(i, _)| i).chain([cmd.len()]);
        for i in cuts {
            let head = &cmd[..i];
            if head.contains('\\') && exists(head) {
                return (head.to_string(), tokens(&cmd[i..]));
            }
        }
    }
    let mut t = tokens(cmd);
    if t.is_empty() {
        return (String::new(), t);
    }
    let program = t.remove(0);
    (program, t)
}

/// Başka bir dosyayı çalıştırmak için kullanılan aracılar.
pub fn is_host(name: &str) -> bool {
    matches!(
        name,
        "rundll32.exe"
            | "regsvr32.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "java.exe"
            | "javaw.exe"
            | "python.exe"
            | "pythonw.exe"
            | "conhost.exe"
    )
}

const PAYLOAD_EXTENSIONS: &[&str] = &[
    "exe", "dll", "ocx", "vbs", "vbe", "js", "jse", "wsf", "hta", "bat", "cmd", "ps1", "jar", "py", "pyw", "scr",
    "com", "pif",
];

/// Asıl çalıştırılan dosyayı bulur: `wscript.exe C:\x\a.vbs` için `C:\x\a.vbs`.
/// Aracı bir dosya göstermiyorsa aracının kendisini döndürür.
pub fn payload(program: &str, args: &[String]) -> String {
    let name = with_exe(base_name(program)).to_ascii_lowercase();
    if is_host(&name) {
        for a in args {
            // rundll32 "C:\x\a.dll,Export" biçimi
            let a = a.split(',').next().unwrap_or(a).trim_matches('\'');
            let absolute = a.get(1..3) == Some(":\\");
            if absolute && PAYLOAD_EXTENSIONS.contains(&extension(a).as_str()) && !is_host(&base_name(a).to_lowercase())
            {
                return a.to_string();
            }
        }
    }
    program.to_string()
}

pub fn with_exe(name: &str) -> String {
    if name.contains('.') { name.to_string() } else { format!("{name}.exe") }
}

/// `powershell -EncodedCommand` içeriğini çözer.
pub fn decode_powershell(args: &[String]) -> Option<String> {
    let i = args.iter().position(|a| {
        let a = a.to_ascii_lowercase();
        a.len() >= 2 && (a.starts_with('-') || a.starts_with('/')) && "encodedcommand".starts_with(&a[1..])
            || a == "-ec"
    })?;
    let bytes = base64(args.get(i + 1)?)?;
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|b| u16::from_le_bytes(*b)).collect();
    Some(String::from_utf16_lossy(&units))
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let (mut buf, mut bits, mut out) = (0u32, 0, Vec::with_capacity(s.len() * 3 / 4));
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_and_unquoted_programs() {
        let none = |_: &str| false;
        assert_eq!(split(r#""C:\a b\x.exe" --run"#, &none), (r"C:\a b\x.exe".into(), vec!["--run".into()]));
        let e = |p: &str| p == r"C:\Program Files\x.exe";
        assert_eq!(split(r"C:\Program Files\x.exe -q", &e), (r"C:\Program Files\x.exe".into(), vec!["-q".into()]));
        assert_eq!(split("", &none).0, "");
    }

    #[test]
    fn unquoted_split_is_utf8_safe() {
        assert_eq!(split(r"C:\Kullanıcı Şöğü\ç.exe -q", &|_| false).0, r"C:\Kullanıcı");
    }

    #[test]
    fn finds_payload_behind_hosts() {
        let p = |c: &str| {
            let (a, b) = split(c, &|_| false);
            payload(&a, &b)
        };
        assert_eq!(p(r"wscript.exe //B C:\Users\a\x.vbs"), r"C:\Users\a\x.vbs");
        assert_eq!(p(r#"rundll32 "C:\Users\a\x.dll",Start"#), r"C:\Users\a\x.dll");
        assert_eq!(p(r"cmd /c start C:\Users\a\x.exe"), r"C:\Users\a\x.exe");
        assert_eq!(p(r"C:\app\y.exe C:\Users\a\x.vbs"), r"C:\app\y.exe");
        assert_eq!(p("powershell -c dir"), "powershell");
    }

    #[test]
    fn decodes_encoded_command() {
        // "iex" UTF-16LE
        let args = vec!["-enc".to_string(), "aQBlAHgA".to_string()];
        assert_eq!(decode_powershell(&args).as_deref(), Some("iex"));
        assert_eq!(decode_powershell(&["-File".into(), "a.ps1".into()]), None);
        // -ExecutionPolicy "encodedcommand" kısaltması değildir
        assert_eq!(decode_powershell(&["-ExecutionPolicy".into(), "Bypass".into()]), None);
    }
}
