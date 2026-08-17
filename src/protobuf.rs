// Minimal protobuf wire format parser for Yellowstone SubscribeRequest.
// Does not depend on prost or yellowstone-grpc-proto.

use std::collections::HashSet;

// A Professional subscription may legitimately carry 100,000 Solana pubkeys
// in one aggregate filter (roughly 4.6 MiB on the protobuf wire). Keep a
// transport safety ceiling above that product limit while still bounding the
// per-stream validation buffer.
pub const MAX_BODY_SIZE: usize = 8 * 1024 * 1024;
const MAX_VARINT_BYTES: usize = 10;

/// Read a varint, return (value, bytes_consumed).
pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    let limit = buf.len().min(MAX_VARINT_BYTES);
    for (i, &byte) in buf[..limit].iter().enumerate() {
        result |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Some((result, i + 1));
        }
    }
    None
}

/// Strict varint reader for security-sensitive validation.
pub fn read_varint_strict(buf: &[u8]) -> Result<(u64, usize), String> {
    if buf.is_empty() {
        return Err("malformed protobuf: truncated varint".to_string());
    }

    let mut result: u64 = 0;
    let limit = buf.len().min(MAX_VARINT_BYTES);
    for (i, &byte) in buf[..limit].iter().enumerate() {
        let low = (byte & 0x7F) as u64;
        if i == MAX_VARINT_BYTES - 1 && low > 1 {
            return Err("malformed protobuf: varint overflow".to_string());
        }
        result |= low << (i * 7);
        if byte & 0x80 == 0 {
            return Ok((result, i + 1));
        }
    }

    if buf.len() < MAX_VARINT_BYTES {
        Err("malformed protobuf: truncated varint".to_string())
    } else {
        Err("malformed protobuf: varint exceeds 10 bytes".to_string())
    }
}

/// Skip a field based on wire type.
pub fn skip_field(wire_type: u8, buf: &[u8]) -> Option<usize> {
    match wire_type {
        0 => read_varint(buf).map(|(_, n)| n),
        1 => (buf.len() >= 8).then_some(8),
        2 => {
            let (len, n) = read_varint(buf)?;
            let len = usize::try_from(len).ok()?;
            let total = n.checked_add(len)?;
            (buf.len() >= total).then_some(total)
        }
        5 => (buf.len() >= 4).then_some(4),
        _ => None,
    }
}

/// Strictly skip a field based on wire type.
pub fn skip_field_strict(wire_type: u8, buf: &[u8]) -> Result<usize, String> {
    match wire_type {
        0 => read_varint_strict(buf).map(|(_, n)| n),
        1 => {
            if buf.len() >= 8 {
                Ok(8)
            } else {
                Err("malformed protobuf: truncated fixed64 field".to_string())
            }
        }
        2 => {
            let (len, n) = read_varint_strict(buf)?;
            let len = usize::try_from(len)
                .map_err(|_| "malformed protobuf: length does not fit usize".to_string())?;
            let total = n
                .checked_add(len)
                .ok_or_else(|| "malformed protobuf: length overflow".to_string())?;
            if buf.len() >= total {
                Ok(total)
            } else {
                Err("malformed protobuf: truncated length-delimited field".to_string())
            }
        }
        5 => {
            if buf.len() >= 4 {
                Ok(4)
            } else {
                Err("malformed protobuf: truncated fixed32 field".to_string())
            }
        }
        _ => Err(format!("malformed protobuf: unsupported wire type {wire_type}")),
    }
}

/// Extract all length-delimited field values for a given field number.
pub fn extract_len_fields(buf: &[u8], target_field: u32) -> Vec<&[u8]> {
    let mut results = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let Some((tag, tag_len)) = read_varint(&buf[pos..]) else {
            break;
        };
        pos += tag_len;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        if field_number == target_field && wire_type == 2 {
            let Some((len, len_bytes)) = read_varint(&buf[pos..]) else {
                break;
            };
            let Some(len) = usize::try_from(len).ok() else { break };
            pos += len_bytes;
            let end = pos.saturating_add(len);
            if end > buf.len() {
                break;
            }
            results.push(&buf[pos..end]);
            pos = end;
        } else {
            let Some(skip) = skip_field(wire_type, &buf[pos..]) else {
                break;
            };
            pos += skip;
        }
    }
    results
}

/// Strictly extract length-delimited field values for a given field number.
pub fn extract_len_fields_strict(
    buf: &[u8],
    target_field: u32,
) -> Result<Vec<&[u8]>, String> {
    let mut results = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, tag_len) = read_varint_strict(&buf[pos..])?;
        pos += tag_len;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        if field_number == 0 {
            return Err("malformed protobuf: field number 0".to_string());
        }

        if field_number == target_field {
            if wire_type != 2 {
                return Err(format!(
                    "malformed protobuf: field {target_field} has wire type {wire_type}, expected 2"
                ));
            }
            let (len, len_bytes) = read_varint_strict(&buf[pos..])?;
            let len = usize::try_from(len)
                .map_err(|_| "malformed protobuf: length does not fit usize".to_string())?;
            pos += len_bytes;
            let end = pos
                .checked_add(len)
                .ok_or_else(|| "malformed protobuf: length overflow".to_string())?;
            if end > buf.len() {
                return Err("malformed protobuf: truncated length-delimited field".to_string());
            }
            results.push(&buf[pos..end]);
            pos = end;
        } else {
            let skip = skip_field_strict(wire_type, &buf[pos..])?;
            pos += skip;
        }
    }
    Ok(results)
}

/// Strictly validate a protobuf message envelope without interpreting fields.
pub fn validate_message_strict(buf: &[u8]) -> Result<(), String> {
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, tag_len) = read_varint_strict(&buf[pos..])?;
        pos += tag_len;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        if field_number == 0 {
            return Err("malformed protobuf: field number 0".to_string());
        }

        let skip = skip_field_strict(wire_type, &buf[pos..])?;
        pos += skip;
    }
    Ok(())
}

/// Count repeated string fields with a given field number.
pub fn count_repeated_strings(buf: &[u8], target_field: u32) -> Vec<String> {
    extract_len_fields(buf, target_field)
        .into_iter()
        .filter_map(|b| std::str::from_utf8(b).ok().map(String::from))
        .collect()
}

/// Strictly read repeated UTF-8 string fields with a given field number.
pub fn count_repeated_strings_strict(
    buf: &[u8],
    target_field: u32,
) -> Result<Vec<String>, String> {
    extract_len_fields_strict(buf, target_field)?
        .into_iter()
        .map(|b| {
            std::str::from_utf8(b)
                .map(String::from)
                .map_err(|_| format!("malformed protobuf: field {target_field} is not valid UTF-8"))
        })
        .collect()
}

/// Extract map<string, T> values: protobuf map entries have field 2 = value.
pub fn extract_map_values(buf: &[u8], map_field: u32) -> Vec<Vec<u8>> {
    extract_len_fields(buf, map_field)
        .into_iter()
        .filter_map(|entry| {
            extract_len_fields(entry, 2)
                .into_iter()
                .next()
                .map(|v| v.to_vec())
        })
        .collect()
}

/// Strictly extract map<string, T> values.
///
/// A well-formed map entry carries the value in field 2. Per the proto3 spec an
/// omitted map value is legal and decodes to the default (empty) message — many
/// clients drop it when the value message has no set fields (e.g. an empty
/// `slots` filter). Treat that case as an empty value rather than rejecting the
/// whole SubscribeRequest.
///
/// Duplicate value fields, however, can be decoded differently by full protobuf
/// implementations than by a first-value parser, so reject them fail-closed.
pub fn extract_map_values_strict(
    buf: &[u8],
    map_field: u32,
) -> Result<Vec<Vec<u8>>, String> {
    let mut values = Vec::new();
    for entry in extract_len_fields_strict(buf, map_field)? {
        let entry_values = extract_len_fields_strict(entry, 2)?;
        match entry_values.as_slice() {
            [value] => {
                let value = *value;
                validate_message_strict(value)?;
                values.push(value.to_vec());
            }
            [] => {
                // Omitted value = default (empty) message — valid proto3.
                values.push(Vec::new());
            }
            _ => {
                return Err(format!(
                    "malformed protobuf: map field {map_field} entry has duplicate values"
                ));
            }
        }
    }
    Ok(values)
}

/// Find a string in the reject set.
pub fn has_rejected(strings: &[String], reject: &HashSet<String>) -> Option<String> {
    strings
        .iter()
        .find(|s| reject.contains(s.as_str()))
        .cloned()
}

/// Read a bool varint field with a given field number.
pub fn read_bool_field(buf: &[u8], target_field: u32) -> Option<bool> {
    let mut pos = 0;
    while pos < buf.len() {
        let Some((tag, tag_len)) = read_varint(&buf[pos..]) else {
            break;
        };
        pos += tag_len;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        if field_number == target_field && wire_type == 0 {
            return read_varint(&buf[pos..]).map(|(val, _)| val != 0);
        }
        let Some(skip) = skip_field(wire_type, &buf[pos..]) else {
            break;
        };
        pos += skip;
    }
    None
}

/// Strictly read a singular bool field with a given field number.
pub fn read_bool_field_strict(
    buf: &[u8],
    target_field: u32,
) -> Result<Option<bool>, String> {
    let mut pos = 0;
    let mut seen = None;
    while pos < buf.len() {
        let (tag, tag_len) = read_varint_strict(&buf[pos..])?;
        pos += tag_len;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;

        if field_number == 0 {
            return Err("malformed protobuf: field number 0".to_string());
        }

        if field_number == target_field {
            if wire_type != 0 {
                return Err(format!(
                    "malformed protobuf: bool field {target_field} has wire type {wire_type}, expected 0"
                ));
            }
            if seen.is_some() {
                return Err(format!(
                    "malformed protobuf: duplicate bool field {target_field}"
                ));
            }
            let (val, n) = read_varint_strict(&buf[pos..])?;
            pos += n;
            seen = Some(val != 0);
        } else {
            let skip = skip_field_strict(wire_type, &buf[pos..])?;
            pos += skip;
        }
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_varint() {
        assert_eq!(Some((1, 1)), read_varint(&[0x01]));
        assert_eq!(Some((300, 2)), read_varint(&[0xAC, 0x02]));
        assert_eq!(None, read_varint(&[]));
        assert_eq!(None, read_varint(&[0x80; 11]));
    }

    #[test]
    fn map_entry_without_value_is_treated_as_empty() {
        // Map field 2 (e.g. slots) with a single entry that has only a key
        // (field 1 = "k") and no value (field 2). Per proto3 an omitted map
        // value is valid and means the default (empty) message, so the whole
        // request must NOT be rejected — the value is an empty byte slice.
        let entry = [0x0A, 0x01, b'k']; // field 1, len 1, "k"
        let mut buf = vec![0x12, entry.len() as u8]; // field 2 (map), len
        buf.extend_from_slice(&entry);

        let values =
            extract_map_values_strict(&buf, 2).expect("missing map value must be accepted");

        assert_eq!(values.len(), 1);
        assert!(values[0].is_empty());
    }

    #[test]
    fn map_entry_with_duplicate_values_is_rejected() {
        // Two field-2 values in one entry stays fail-closed (ambiguous decode).
        let entry = [0x0A, 0x01, b'k', 0x12, 0x00, 0x12, 0x00]; // key + two empty values
        let mut buf = vec![0x12, entry.len() as u8];
        buf.extend_from_slice(&entry);

        let err = extract_map_values_strict(&buf, 2).unwrap_err();

        assert!(err.contains("duplicate values"), "{err}");
    }
}
