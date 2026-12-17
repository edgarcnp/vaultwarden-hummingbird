//! Shared S3 endpoint origin parser used by config validation and the S3 adapter.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
}

/// Parse a validated-shaped endpoint origin into scheme, unbracketed host, and
/// optional port. The caller enforces the HTTP policy for the scheme.
pub fn parse_endpoint(raw: &str) -> Result<Endpoint, &'static str> {
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err("expected an http(s) endpoint origin");
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("expected an endpoint origin without credentials or path");
    }
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let Some((host, after)) = inner.split_once(']') else {
            return Err("invalid bracketed host");
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return Err("invalid host");
        }
        let port = if after.is_empty() {
            None
        } else {
            let Some(port) = after.strip_prefix(':') else {
                return Err("invalid authority");
            };
            Some(parse_port(port)?)
        };
        (host.to_owned(), port)
    } else {
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) => (host, Some(parse_port(port)?)),
            None => (rest, None),
        };
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            return Err("invalid host");
        }
        (host.to_owned(), port)
    };
    Ok(Endpoint {
        scheme: scheme.to_owned(),
        host,
        port,
    })
}

fn parse_port(port: &str) -> Result<u16, &'static str> {
    match port.parse::<u16>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err("invalid port"),
    }
}
