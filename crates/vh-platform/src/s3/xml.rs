//! Minimal S3 ListObjectsV2 XML parser.
use vh_domain::ports::ListedObject;

pub struct ListPage {
    pub objects: Vec<ListedObject>,
    pub next_token: Option<String>,
}

pub fn parse_list(xml: &str) -> Result<ListPage, String> {
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start + "<Contents>".len()..];
        let Some(end) = after.find("</Contents>") else {
            return Err("unterminated Contents element".into());
        };
        let block = &after[..end];
        let key = extract_tag(block, "Key").ok_or_else(|| "Contents missing Key".to_string())?;
        let size_text =
            extract_tag(block, "Size").ok_or_else(|| "Contents missing Size".to_string())?;
        let size = size_text
            .parse::<u64>()
            .map_err(|_| "invalid object Size".to_string())?;
        objects.push(ListedObject {
            key: xml_unescape(&key),
            size,
            last_modified: None,
        });
        rest = &after[end + "</Contents>".len()..];
    }
    let truncated =
        extract_tag(xml, "IsTruncated").is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let next_token = if truncated {
        let token = extract_tag(xml, "NextContinuationToken")
            .map(|value| xml_unescape(&value))
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "truncated listing missing continuation token".to_string())?;
        Some(token)
    } else {
        None
    };
    Ok(ListPage {
        objects,
        next_token,
    })
}

fn extract_tag(input: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = input.find(&open)? + open.len();
    let rest = &input[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].to_owned())
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let Some(semi) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let entity = &after[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            other if other.starts_with("#x") || other.starts_with("#X") => {
                u32::from_str_radix(&other[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            other if other.starts_with('#') => {
                other[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
        } else {
            out.push_str(&after[..=semi]);
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_listing_requires_a_non_empty_token() {
        let missing = "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
        assert!(parse_list(missing).is_err());
        let empty = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken></ListBucketResult>";
        assert!(parse_list(empty).is_err());
        let ok = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>abc</NextContinuationToken></ListBucketResult>";
        assert_eq!(parse_list(ok).unwrap().next_token.as_deref(), Some("abc"));
    }
}
