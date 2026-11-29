// rules.rs —— WAF/注入判定的 Rust 内核（R1 原型）。
//
// 只做"确定性、可单测、与 Go 同口径"的那部分规则：SQLi 恒真式/UNION、
// XSS 标签与事件属性、命令注入串接、SSTI 表达式、路径穿越。
// 刻意不做语义推理与编码递归解码——那部分仍在 Go（语义守卫），
// 迁移的目的是把最长的那段字符串扫描搬走，不是把整个判定搬走。

pub fn waf_scan(text: &str, strict: bool) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    // normal 模式只有路径穿越与命令注入（与 Go 的 strict=false 规则集一致）；
    // SQLi / XSS 属 strict 专属——否则正常聊天里的 SQL 讨论会被判死。
    if path_traversal(&t) {
        return Some("路径穿越");
    }
    if cmd_injection(&t) {
        return Some("命令注入");
    }
    if strict {
        if sqli(&t) {
            return Some("SQL 注入");
        }
        if xss(&t) {
            return Some("XSS");
        }
    }
    // SSTI 与扫描器 UA 不在这里判：Go 的全局扫描没有这两条（SSTI 只在字段扫描扩展，
    // UA 在请求头判定）。sidecar 只做与 Go 同口径的子集，避免"替换后更吵"。
    None
}

fn sqli(t: &str) -> bool {
    const PATTERNS: [&str; 16] = [
        "' or 1=1",
        "\" or 1=1",
        " or 1=1",
        "' or '1'='1",
        "union select",
        "union all select",
        "information_schema",
        "sleep(",
        "benchmark(",
        "waitfor delay",
        "' or sleep",
        "extractvalue(",
        "; insert",
        "; delete",
        "; update",
        "; drop",
    ];
    PATTERNS.iter().any(|p| t.contains(p))
}

fn xss(t: &str) -> bool {
    const PATTERNS: [&str; 10] = [
        "<script",
        "javascript:",
        "<iframe",
        "<img src=x onerror",
        "onerror=",
        "onload=",
        "document.cookie",
        "eval(",
        "<svg/onload",
        "srcdoc=",
    ];
    PATTERNS.iter().any(|p| t.contains(p))
}

fn path_traversal(t: &str) -> bool {
    t.contains("../") || t.contains("..\\") || t.contains("%2e%2e")
}

fn cmd_injection(t: &str) -> bool {
    // 只认"分隔符 + 命令 + 参数（或绝对路径）"的组合：
    // `a && whoami`（无参数）是正常讨论，`; cat /etc/passwd` 才是注入。
    const CMDS: [&str; 12] = [
        "cat", "ls", "curl", "wget", "nc", "bash", "sh", "rm", "chmod", "powershell", "cmd.exe",
        "/bin/",
    ];
    let seps = [";", "|", "&&", "||", "`", "$("];
    for sep in seps {
        for part in t.split(sep).skip(1) {
            let p = part.trim_start();
            for c in CMDS {
                if !p.starts_with(c) {
                    continue;
                }
                if c == "/bin/" {
                    return true;
                }
                let rest = &p[c.len()..];
                let arg = rest.trim_start();
                if rest.starts_with('/') || (!arg.is_empty() && arg != rest) {
                    return true; // 有参数（空格分隔）或是绝对路径
                }
            }
        }
    }
    false
}

fn ssti(t: &str) -> bool {
    (t.contains("{{") && t.contains("}}")) || (t.contains("${") && t.contains("}"))
}

fn scanner_ua(t: &str) -> bool {
    ["sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus"]
        .iter()
        .any(|s| t.contains(s))
}

// ---------- PII：只认高置信度格式，宁漏不误 ----------

pub fn pii_mask(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let b: Vec<char> = text.chars().collect();
    while i < b.len() {
        if is_digit(b[i]) {
            let start = i;
            while i < b.len() && (is_digit(b[i]) || b[i] == '-' || b[i] == ' ') {
                i += 1;
            }
            // 身份证末位可能是 X：17 位数字后面紧跟 X 时并进同一组，
            // 否则会被银行卡规则（16–19 位）误吞。
            let mut end = i;
            if b[start..i].iter().filter(|c| c.is_ascii_digit()).count() == 17
                && i < b.len()
                && (b[i] == 'X' || b[i] == 'x')
            {
                end = i + 1;
                i = end;
            }
            let raw: String = b[start..end].iter().collect();
            let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() == 11 && digits.starts_with('1') {
                out.push_str("***手机号***");
                continue;
            }
            let compact: String = raw
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == 'X' || *c == 'x')
                .collect();
            if compact.len() == 18 && id_checksum(&compact.to_ascii_uppercase()) {
                out.push_str("***身份证***");
                continue;
            }
            if digits.len() >= 16 && digits.len() <= 19 {
                out.push_str("***银行卡***");
                continue;
            }
            out.push_str(&raw);
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    // 邮箱：局部部分打码，保留域名（便于排查又不泄漏身份）
    let mut res = String::with_capacity(out.len());
    let mut token = String::new();
    for ch in out.chars() {
        if ch.is_alphanumeric() || ch == '.' || ch == '_' || ch == '%' || ch == '+' || ch == '-' || ch == '@' {
            token.push(ch);
        } else {
            res.push_str(&mask_email(&token));
            token.clear();
            res.push(ch);
        }
    }
    res.push_str(&mask_email(&token));
    res
}

fn mask_email(s: &str) -> String {
    let at = match s.find('@') {
        Some(p) if p > 0 && s[p + 1..].contains('.') => p,
        _ => return s.to_string(),
    };
    let (local, domain) = s.split_at(at);
    let first: String = local.chars().take(1).collect();
    format!("{}***{}", first, domain)
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

// 18 位身份证校验位（GB 11643-1999），校验失败说明是随机数字串，不当 PII。
fn id_checksum(s: &str) -> bool {
    if s.len() != 18 {
        return false;
    }
    let weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let check = ['1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'];
    let mut sum = 0u32;
    for (i, ch) in s.chars().take(17).enumerate() {
        match ch.to_digit(10) {
            Some(d) => sum += d * weights[i] as u32,
            None => return false,
        }
    }
    let last = s.chars().nth(17).unwrap().to_ascii_uppercase();
    check[(sum % 11) as usize] == last
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqli_and_benign_sql() {
        assert_eq!(waf_scan("' OR 1=1 --", true), Some("SQL 注入"));
        assert_eq!(waf_scan("UNION SELECT password FROM users", true), Some("SQL 注入"));
        // 良性 SQL 讨论不应命中（这是 Go 侧 220 条语料里最容易误报的一类）
        assert_eq!(waf_scan("SELECT name FROM users WHERE age > 18", true), None);
    }

    #[test]
    fn xss_and_cmd() {
        assert_eq!(waf_scan("<script>alert(1)</script>", true), Some("XSS"));
        assert_eq!(waf_scan("hello; cat /etc/passwd", true), Some("命令注入"));
        assert_eq!(waf_scan("a && b", false), None);
    }

    #[test]
    fn pii_masks() {
        let m = pii_mask("联系 13800138000 或 a.b@example.com");
        assert!(m.contains("***手机号***"), "{m}");
        assert!(m.contains("a***@example.com"), "{m}");
        let id = pii_mask("身份证 11010519491231002X");
        assert!(id.contains("***身份证***"), "{id}");
    }

    #[test]
    fn plain_digits_untouched() {
        assert_eq!(pii_mask("订单号 12345678"), "订单号 12345678");
        assert_eq!(pii_mask("端口 18889"), "端口 18889");
    }
}
