/// A user's uid, gid, home and shell, from /etc/passwd.
pub fn lookup(user: &str) -> Option<(u32, u32, String, String)> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;

    text.lines().find_map(|line| {
        let parts: Vec<&str> = line.split(':').collect();
        (parts.len() >= 7 && parts[0] == user).then(|| {
            (
                parts[2].parse().ok()?,
                parts[3].parse().ok()?,
                parts[5].to_string(),
                parts[6].to_string(),
            )
                .into()
        })?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_lookup_finds_root() {
        if std::path::Path::new("/etc/passwd").exists() {
            let (uid, _, home, _) = lookup("root").expect("root exists");
            assert_eq!(uid, 0);
            assert!(!home.is_empty());
        }
        assert!(lookup("definitely-not-a-user").is_none());
    }
}
