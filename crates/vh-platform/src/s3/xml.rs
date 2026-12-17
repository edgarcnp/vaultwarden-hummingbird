//! Minimal S3 ListObjectsV2 XML parser.
use vh_domain::ports::ListedObject;

pub struct ListPage {
    pub objects: Vec<ListedObject>,
    pub next_token: Option<String>,
}

pub fn parse_upload_id(xml: &str) -> Result<String, String> {
    let raw = extract_tag(xml, "UploadId")
        .ok_or_else(|| "initiate multipart upload response missing UploadId".to_string())?;
    let id = xml_unescape(&raw);
    if id.is_empty() || id.len() > 1024 || id.chars().any(char::is_control) {
        return Err("invalid multipart upload id".into());
    }
    Ok(id)
}

pub fn complete_body(parts: &[(u32, String)]) -> Result<String, String> {
    if parts.is_empty() {
        return Err("multipart upload has no parts".into());
    }
    let mut out = String::from("<CompleteMultipartUpload>");
    for (number, etag) in parts {
        if *number == 0 || etag.is_empty() || etag.chars().any(char::is_control) {
            return Err("invalid multipart part".into());
        }
        out.push_str(&format!(
            "<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag></Part>",
            xml_escape(etag)
        ));
    }
    out.push_str("</CompleteMultipartUpload>");
    Ok(out)
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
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
        let key = xml_unescape(&key);
        crate::object_key::validate_key(&key).map_err(|e| e.to_string())?;
        objects.push(ListedObject {
            key,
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
    fn multipart_upload_id_and_completion_body_are_validated() {
        assert_eq!(
            parse_upload_id(
                "<InitiateMultipartUploadResult><UploadId>abc&amp;123</UploadId></InitiateMultipartUploadResult>"
            )
            .unwrap(),
            "abc&123"
        );
        for bad in [
            "<InitiateMultipartUploadResult></InitiateMultipartUploadResult>",
            "<UploadId></UploadId>",
            "<UploadId>bad\nid</UploadId>",
        ] {
            assert!(parse_upload_id(bad).is_err(), "accepted {bad:?}");
        }

        let parts = vec![(1, "\"one\"".to_string()), (2, "a&b".to_string())];
        let body = complete_body(&parts).unwrap();
        assert_eq!(
            body,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;one&quot;</ETag></Part><Part><PartNumber>2</PartNumber><ETag>a&amp;b</ETag></Part></CompleteMultipartUpload>"
        );
        assert!(complete_body(&[]).is_err());
        assert!(complete_body(&[(0, "\"x\"".to_string())]).is_err());
        assert!(complete_body(&[(1, String::new())]).is_err());
        assert!(complete_body(&[(1, "bad\netag".to_string())]).is_err());
    }

    #[test]
    fn truncated_listing_requires_a_non_empty_token() {
        let missing = "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>";
        assert!(parse_list(missing).is_err());
        let empty = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken></ListBucketResult>";
        assert!(parse_list(empty).is_err());
        let ok = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>abc</NextContinuationToken></ListBucketResult>";
        assert_eq!(parse_list(ok).unwrap().next_token.as_deref(), Some("abc"));
    }

    #[test]
    fn listing_keys_are_validated_after_xml_unescape() {
        let control = "<ListBucketResult><Contents><Key>bad&#10;key</Key><Size>1</Size></Contents></ListBucketResult>";
        assert!(parse_list(control).is_err());
        let huge = format!(
            "<ListBucketResult><Contents><Key>{}</Key><Size>1</Size></Contents></ListBucketResult>",
            "k".repeat(1025)
        );
        assert!(parse_list(&huge).is_err());
        let ok = "<ListBucketResult><Contents><Key>team/objects/abc</Key><Size>3</Size></Contents></ListBucketResult>";
        assert_eq!(parse_list(ok).unwrap().objects[0].key, "team/objects/abc");
    }
}
