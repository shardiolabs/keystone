//! ADR 0062 §5: closed v1 chat multimodal request grammar, strict inline
//! PNG/JPEG header verification, and content-free error mapping.
//!
//! Shared across `keystone-adapters` (forwarder), `keystone-router`
//! (pre-activation, per-lease, and batch gating), and `keystone-agent`
//! (host ingress). No error message ever echoes caller URLs, data URIs,
//! base64 bytes, or prompt text.

use keystone_domain::launch::MultimodalSettings;
use serde_json::Value;

/// Maximum total decoded image bytes across all image parts in one chat request
/// (6 MiB, bounded within `inference_body_limit`).
pub const MAX_TOTAL_IMAGE_BYTES: usize = 6 * 1024 * 1024;
/// Minimum allowed image width or height in pixels.
pub const MIN_IMAGE_DIM: u32 = 32;
/// Maximum allowed image width or height in pixels.
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Maximum allowed image aspect ratio (`max(w, h) <= min(w, h) * 32`).
pub const MAX_ASPECT_RATIO: u64 = 32;
/// Maximum total pixels across all images in one chat request.
pub const MAX_TOTAL_PIXELS: u64 = 8_388_608;

/// Fixed, content-free message used whenever an upstream engine rejects an
/// image-bearing chat request on an opted-in multimodal deployment.
pub const CONTENT_FREE_REJECTION_MESSAGE: &str = "the engine rejected the multimodal chat request";

/// Fixed, content-free message used whenever an upstream engine errors while
/// handling an image-bearing chat request on an opted-in multimodal deployment.
pub const CONTENT_FREE_ENGINE_ERROR_MESSAGE: &str =
    "the engine failed while processing the multimodal chat request";

/// Direct non-typed media keys forbidden on chat message objects when
/// `engine_config.multimodal` is declared.
const FORBIDDEN_MESSAGE_MEDIA_KEYS: &[&str] = &[
    "image",
    "images",
    "video",
    "videos",
    "audio",
    "audios",
    "input_audio",
    "input_image",
    "input_video",
    "image_url",
    "video_url",
    "audio_url",
    "image_embeds",
    "audio_embeds",
    "video_embeds",
    "uuid",
    "file",
    "files",
    "mm_data",
    "media",
];

/// Summary returned after validating a chat request against an opted-in
/// deployment's [`MultimodalSettings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatMultimodalCheck {
    pub image_count: usize,
}

impl ChatMultimodalCheck {
    /// Whether the request carries one or more image inputs, requiring
    /// content-free upstream error mapping across collected, SSE, ingress,
    /// and batch paths (ADR 0062 §5).
    pub const fn has_images(self) -> bool {
        self.image_count > 0
    }
}

/// Deterministic, content-free refusal produced by [`validate_chat_multimodal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatMultimodalRefusal {
    /// Modality, content shape, role, or field outside the closed v1 grammar.
    InputUnsupported(&'static str),
    /// Non-`data:` URL or unsupported media source scheme (ADR 0062 Q2).
    ImageSourceUnsupported(&'static str),
    /// Image count exceeded `multimodal.images.max_per_prompt`.
    ImageLimitExceeded { max: u32 },
    /// Malformed data URI, invalid base64, unsupported MIME, corrupt/unsupported
    /// PNG/JPEG header, or image byte/dimension/pixel limit exceeded.
    InvalidRequest(&'static str),
}

impl ChatMultimodalRefusal {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InputUnsupported(_) => "input_unsupported",
            Self::ImageSourceUnsupported(_) => "image_source_unsupported",
            Self::ImageLimitExceeded { .. } => "image_limit_exceeded",
            Self::InvalidRequest(_) => "invalid_request",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::InputUnsupported(msg)
            | Self::ImageSourceUnsupported(msg)
            | Self::InvalidRequest(msg) => (*msg).to_owned(),
            Self::ImageLimitExceeded { max } => {
                format!("request exceeds maximum of {max} images per prompt")
            }
        }
    }
}

impl std::fmt::Display for ChatMultimodalRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl From<ChatMultimodalRefusal> for crate::traits::AdapterError {
    fn from(refusal: ChatMultimodalRefusal) -> Self {
        match refusal {
            ChatMultimodalRefusal::InputUnsupported(msg) => Self::InputUnsupported(msg),
            ChatMultimodalRefusal::ImageSourceUnsupported(msg) => Self::ImageSourceUnsupported(msg),
            ChatMultimodalRefusal::ImageLimitExceeded { max } => Self::ImageLimitExceeded { max },
            ChatMultimodalRefusal::InvalidRequest(msg) => Self::InvalidMultimodalRequest(msg),
        }
    }
}

/// Validate a chat completion request body against an opted-in deployment's
/// normalized [`MultimodalSettings`] (ADR 0062 §5).
///
/// Never echoes caller payloads, URLs, or image bytes in error messages.
pub fn validate_chat_multimodal(
    body: &Value,
    policy: &MultimodalSettings,
) -> Result<ChatMultimodalCheck, ChatMultimodalRefusal> {
    let Some(obj) = body.as_object() else {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "chat request body must be a JSON object",
        ));
    };
    let Some(messages) = obj.get("messages").and_then(Value::as_array) else {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "chat request `messages` must be an array",
        ));
    };

    let mut image_count: usize = 0;
    let mut total_image_bytes: usize = 0;
    let mut total_pixels: u64 = 0;

    for msg in messages {
        let Some(msg_obj) = msg.as_object() else {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "each entry in `messages` must be a JSON object",
            ));
        };
        for key in msg_obj.keys() {
            if FORBIDDEN_MESSAGE_MEDIA_KEYS.contains(&key.as_str()) {
                return Err(ChatMultimodalRefusal::InputUnsupported(
                    "direct media fields on chat messages are not supported",
                ));
            }
        }

        let role = msg_obj.get("role").and_then(Value::as_str);
        match msg_obj.get("content") {
            None | Some(Value::Null) => {
                let assistant_tool_calls = role == Some("assistant")
                    && msg_obj
                        .get("tool_calls")
                        .and_then(Value::as_array)
                        .is_some();
                if !assistant_tool_calls {
                    return Err(ChatMultimodalRefusal::InputUnsupported(
                        "message `content` must be a string or an array of typed content parts",
                    ));
                }
            }
            Some(Value::String(_)) => {}
            Some(Value::Array(parts)) => {
                for part in parts {
                    let Some(part_obj) = part.as_object() else {
                        return Err(ChatMultimodalRefusal::InputUnsupported(
                            "message content parts must be JSON objects",
                        ));
                    };
                    let Some(kind) = part_obj.get("type").and_then(Value::as_str) else {
                        return Err(ChatMultimodalRefusal::InputUnsupported(
                            "message content part must declare a string `type`",
                        ));
                    };
                    match kind {
                        "text" => {
                            for key in part_obj.keys() {
                                if key != "type" && key != "text" {
                                    return Err(ChatMultimodalRefusal::InputUnsupported(
                                        "text content part carries unsupported fields",
                                    ));
                                }
                            }
                            if !part_obj.get("text").is_some_and(Value::is_string) {
                                return Err(ChatMultimodalRefusal::InvalidRequest(
                                    "text content part must carry a string `text` field",
                                ));
                            }
                        }
                        "image_url" => {
                            // ADR 0062 §5 + Q2: modality refusal takes precedence over
                            // `image_source_unsupported` when `images.enabled == false`.
                            if !policy.images.enabled {
                                return Err(ChatMultimodalRefusal::InputUnsupported(
                                    "image inputs are disabled for this deployment",
                                ));
                            }
                            if role != Some("user") {
                                return Err(ChatMultimodalRefusal::InputUnsupported(
                                    "image_url content parts are only supported on user messages",
                                ));
                            }
                            for key in part_obj.keys() {
                                if key != "type" && key != "image_url" {
                                    return Err(ChatMultimodalRefusal::InputUnsupported(
                                        "image_url content part carries unsupported fields",
                                    ));
                                }
                            }
                            let Some(image_obj) =
                                part_obj.get("image_url").and_then(Value::as_object)
                            else {
                                return Err(ChatMultimodalRefusal::InvalidRequest(
                                    "image_url content part must carry an `image_url` object",
                                ));
                            };
                            for key in image_obj.keys() {
                                if key != "url" && key != "detail" {
                                    return Err(ChatMultimodalRefusal::InputUnsupported(
                                        "image_url object carries unsupported fields",
                                    ));
                                }
                            }
                            if let Some(detail) = image_obj.get("detail") {
                                if detail.as_str() != Some("auto") {
                                    return Err(ChatMultimodalRefusal::InputUnsupported(
                                        "image_url.detail must be omitted or \"auto\"",
                                    ));
                                }
                            }
                            let Some(url) = image_obj.get("url").and_then(Value::as_str) else {
                                return Err(ChatMultimodalRefusal::InvalidRequest(
                                    "image_url.url must be a string",
                                ));
                            };
                            image_count += 1;
                            if let Some(max) = policy.images.max_per_prompt {
                                if image_count > max as usize {
                                    return Err(ChatMultimodalRefusal::ImageLimitExceeded { max });
                                }
                            }
                            validate_inline_image_uri(
                                url,
                                &mut total_image_bytes,
                                &mut total_pixels,
                            )?;
                        }
                        _ => {
                            return Err(ChatMultimodalRefusal::InputUnsupported(
                                "unsupported content part type",
                            ));
                        }
                    }
                }
            }
            Some(_) => {
                return Err(ChatMultimodalRefusal::InputUnsupported(
                    "message `content` must be a string or an array of typed content parts",
                ));
            }
        }
    }

    Ok(ChatMultimodalCheck { image_count })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageFormat {
    Png,
    Jpeg,
}

fn validate_inline_image_uri(
    url: &str,
    total_image_bytes: &mut usize,
    total_pixels: &mut u64,
) -> Result<(), ChatMultimodalRefusal> {
    let Some(rest) = url.strip_prefix("data:") else {
        return Err(ChatMultimodalRefusal::ImageSourceUnsupported(
            "only inline base64 data: URIs for image/png and image/jpeg are supported",
        ));
    };
    let Some((header, b64)) = rest.split_once(',') else {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "malformed inline image data URI",
        ));
    };
    let format = match header {
        "image/png;base64" => ImageFormat::Png,
        "image/jpeg;base64" => ImageFormat::Jpeg,
        _ => {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "inline image data URI must use image/png;base64 or image/jpeg;base64",
            ));
        }
    };
    let decoded = decode_strict_base64(
        b64,
        MAX_TOTAL_IMAGE_BYTES.saturating_sub(*total_image_bytes),
    )?;
    *total_image_bytes = total_image_bytes.saturating_add(decoded.len());
    if *total_image_bytes > MAX_TOTAL_IMAGE_BYTES {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "total decoded image bytes exceed the 6 MiB limit",
        ));
    }
    let (width, height) = match format {
        ImageFormat::Png => parse_png_dimensions(&decoded)?,
        ImageFormat::Jpeg => parse_jpeg_dimensions(&decoded)?,
    };
    if !(MIN_IMAGE_DIM..=MAX_IMAGE_DIM).contains(&width)
        || !(MIN_IMAGE_DIM..=MAX_IMAGE_DIM).contains(&height)
    {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "image dimensions must be between 32 and 4096 pixels",
        ));
    }
    let lo = u64::from(width.min(height));
    let hi = u64::from(width.max(height));
    if hi > lo.saturating_mul(MAX_ASPECT_RATIO) {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "image aspect ratio exceeds 32:1",
        ));
    }
    *total_pixels = total_pixels.saturating_add(u64::from(width) * u64::from(height));
    if *total_pixels > MAX_TOTAL_PIXELS {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "total image pixels exceed the 8,388,608 pixel limit",
        ));
    }
    Ok(())
}

/// Strict RFC 4648 base64 decoder: non-empty, length divisible by 4, no
/// whitespace, canonical trailing padding bits, and bounded decoded length.
fn decode_strict_base64(input: &str, max_bytes: usize) -> Result<Vec<u8>, ChatMultimodalRefusal> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "inline image payload must be non-empty canonical base64",
        ));
    }
    let pad = if bytes.ends_with(b"==") {
        2
    } else if bytes.ends_with(b"=") {
        1
    } else {
        0
    };
    let expected_len = (bytes.len() / 4) * 3 - pad;
    if expected_len == 0 {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "inline image payload must be non-empty",
        ));
    }
    if expected_len > max_bytes {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "total decoded image bytes exceed the 6 MiB limit",
        ));
    }

    let mut out = Vec::with_capacity(expected_len);
    let (chunks, _) = bytes.as_chunks::<4>();
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = b64_val(chunk[0]).ok_or(ChatMultimodalRefusal::InvalidRequest(
            "invalid base64 character in inline image payload",
        ))?;
        let b = b64_val(chunk[1]).ok_or(ChatMultimodalRefusal::InvalidRequest(
            "invalid base64 character in inline image payload",
        ))?;
        if is_last && chunk[2] == b'=' && chunk[3] == b'=' {
            // 1 output byte; lower 4 bits of `b` must be zero.
            if (b & 0x0f) != 0 {
                return Err(ChatMultimodalRefusal::InvalidRequest(
                    "non-canonical base64 padding in inline image payload",
                ));
            }
            out.push((a << 2) | (b >> 4));
        } else if is_last && chunk[3] == b'=' {
            let c = b64_val(chunk[2]).ok_or(ChatMultimodalRefusal::InvalidRequest(
                "invalid base64 character in inline image payload",
            ))?;
            // 2 output bytes; lower 2 bits of `c` must be zero.
            if (c & 0x03) != 0 {
                return Err(ChatMultimodalRefusal::InvalidRequest(
                    "non-canonical base64 padding in inline image payload",
                ));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(chunk[2]).ok_or(ChatMultimodalRefusal::InvalidRequest(
                "invalid base64 character in inline image payload",
            ))?;
            let d = b64_val(chunk[3]).ok_or(ChatMultimodalRefusal::InvalidRequest(
                "invalid base64 character in inline image payload",
            ))?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

#[inline]
const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Verify PNG signature, IHDR header fields, structural chunk boundaries, and
/// reject animated PNGs (`acTL`).
fn parse_png_dimensions(bytes: &[u8]) -> Result<(u32, u32), ChatMultimodalRefusal> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 33 || &bytes[..8] != PNG_SIG {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "invalid or corrupt PNG header",
        ));
    }
    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "PNG must begin with a valid IHDR chunk",
        ));
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];
    let interlace = bytes[28];

    let valid_depth = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    };
    if !valid_depth || compression != 0 || filter != 0 || interlace > 1 {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "corrupt PNG IHDR parameters",
        ));
    }

    // Walk chunk headers to reject APNG (`acTL`), missing `IDAT`, trailing
    // bytes after `IEND`, and truncated containers.
    let mut pos: usize = 8;
    let mut saw_idat = false;
    let mut saw_iend = false;
    while pos < bytes.len() {
        if pos + 12 > bytes.len() {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "truncated PNG chunk header",
            ));
        }
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let next = pos.checked_add(12).and_then(|v| v.checked_add(len)).ok_or(
            ChatMultimodalRefusal::InvalidRequest("corrupt PNG chunk length"),
        )?;
        if next > bytes.len() {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "truncated PNG chunk payload",
            ));
        }
        if kind == b"acTL" {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "animated PNG (APNG) images are not supported",
            ));
        }
        if kind == b"IDAT" {
            saw_idat = true;
        }
        pos = next;
        if kind == b"IEND" {
            saw_iend = true;
            break;
        }
    }
    if !saw_iend || pos != bytes.len() {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "PNG must terminate cleanly at IEND",
        ));
    }
    if !saw_idat {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "PNG is missing image data (IDAT)",
        ));
    }

    Ok((width, height))
}

/// Verify JPEG SOI and baseline/progressive SOF0 (`0xC0`) or SOF2 (`0xC2`)
/// frame header, rejecting CMYK/4-component and unsupported/corrupt JPEGs.
fn parse_jpeg_dimensions(bytes: &[u8]) -> Result<(u32, u32), ChatMultimodalRefusal> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(ChatMultimodalRefusal::InvalidRequest(
            "invalid or corrupt JPEG header",
        ));
    }
    let mut pos: usize = 2;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "corrupt JPEG marker stream",
            ));
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(ChatMultimodalRefusal::InvalidRequest(
                "truncated JPEG marker",
            ));
        }
        let marker = bytes[pos];
        pos += 1;

        match marker {
            0x00 => {
                return Err(ChatMultimodalRefusal::InvalidRequest(
                    "corrupt JPEG marker byte",
                ));
            }
            // Standalone markers with no payload length.
            0x01 | 0xD0..=0xD8 => continue,
            // EOI or SOS before finding SOF means no valid frame header.
            0xD9 | 0xDA => {
                return Err(ChatMultimodalRefusal::InvalidRequest(
                    "JPEG is missing a baseline or progressive SOF header",
                ));
            }
            // Unsupported SOF encodings (extended sequential, lossless, arithmetic, etc.).
            0xC1 | 0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                return Err(ChatMultimodalRefusal::InvalidRequest(
                    "unsupported JPEG encoding; only baseline (SOF0) and progressive (SOF2) are supported",
                ));
            }
            // Baseline (SOF0) and progressive (SOF2).
            0xC0 | 0xC2 => {
                if pos + 8 > bytes.len() {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "truncated JPEG SOF header",
                    ));
                }
                let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if seg_len < 8 || pos + seg_len > bytes.len() {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "corrupt JPEG SOF segment length",
                    ));
                }
                let precision = bytes[pos + 2];
                let height = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
                let width = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
                let components = bytes[pos + 7];
                if precision != 8 {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "unsupported JPEG sample precision (only 8-bit JPEG is supported)",
                    ));
                }
                if !matches!(components, 1 | 3) {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "unsupported JPEG color space (CMYK and non-RGB/grayscale images are not supported)",
                    ));
                }
                if seg_len != 8 + 3 * usize::from(components) {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "corrupt JPEG SOF component table",
                    ));
                }
                return Ok((width, height));
            }
            // Any other marker segment carries a 2-byte big-endian length including itself.
            _ => {
                if pos + 2 > bytes.len() {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "truncated JPEG segment length",
                    ));
                }
                let seg_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
                if seg_len < 2 || pos + seg_len > bytes.len() {
                    return Err(ChatMultimodalRefusal::InvalidRequest(
                        "corrupt JPEG segment length",
                    ));
                }
                pos += seg_len;
            }
        }
    }
    Err(ChatMultimodalRefusal::InvalidRequest(
        "JPEG ended before a valid SOF0/SOF2 header",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_domain::launch::ImageInputSettings;
    use serde_json::json;

    fn enabled_policy(max_per_prompt: Option<u32>) -> MultimodalSettings {
        MultimodalSettings {
            images: ImageInputSettings {
                enabled: true,
                max_per_prompt,
                min_tokens: None,
                max_tokens: None,
            },
        }
    }

    fn disabled_policy() -> MultimodalSettings {
        MultimodalSettings {
            images: ImageInputSettings {
                enabled: false,
                max_per_prompt: None,
                min_tokens: None,
                max_tokens: None,
            },
        }
    }

    /// Minimal structurally valid PNG container (`IHDR` + `IEND`).
    pub(crate) fn synthetic_png(width: u32, height: u32, extra_chunk: Option<&[u8; 4]>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        // IHDR (13 bytes)
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
        out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        if let Some(chunk) = extra_chunk {
            out.extend_from_slice(&8u32.to_be_bytes());
            out.extend_from_slice(chunk);
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&[0, 0, 0, 0]);
        }
        // Minimal 1-byte IDAT chunk
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"IDAT");
        out.push(0);
        out.extend_from_slice(&[0, 0, 0, 0]);
        // IEND (0 bytes)
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&[0, 0, 0, 0]);
        out
    }

    /// Minimal structurally valid JPEG container (`SOI` + `SOF` + `EOI`).
    pub(crate) fn synthetic_jpeg(
        width: u16,
        height: u16,
        sof_marker: u8,
        components: u8,
    ) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, sof_marker];
        let seg_len = 8u16 + 3 * u16::from(components);
        out.extend_from_slice(&seg_len.to_be_bytes());
        out.push(8); // precision
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.push(components);
        for c in 1..=components {
            out.extend_from_slice(&[c, 0x11, 0]);
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn encode_b64(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn png_uri(w: u32, h: u32) -> String {
        format!(
            "data:image/png;base64,{}",
            encode_b64(&synthetic_png(w, h, None))
        )
    }

    fn jpeg_uri(w: u16, h: u16) -> String {
        format!(
            "data:image/jpeg;base64,{}",
            encode_b64(&synthetic_jpeg(w, h, 0xC0, 3))
        )
    }

    #[test]
    fn accepts_valid_png_jpeg_text_and_assistant_tool_calls() {
        let body = json!({
            "model": "vlm",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function"}]},
                {"role": "user", "content": [
                    {"type": "text", "text": "Compare these."},
                    {"type": "image_url", "image_url": {"url": png_uri(64, 64)}},
                    {"type": "image_url", "image_url": {"url": jpeg_uri(128, 96), "detail": "auto"}}
                ]}
            ]
        });
        let check = validate_chat_multimodal(&body, &enabled_policy(Some(4))).unwrap();
        assert_eq!(check.image_count, 2);
        assert!(check.has_images());
    }

    #[test]
    fn images_disabled_prefers_input_unsupported_over_image_source_unsupported() {
        let body = json!({
            "model": "text-only",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}
                ]
            }]
        });
        let err = validate_chat_multimodal(&body, &disabled_policy()).unwrap_err();
        assert_eq!(err.code(), "input_unsupported");
    }

    #[test]
    fn enabled_refuses_remote_urls_with_image_source_unsupported_and_never_echoes_url() {
        let secret_url = "https://internal.corp/secret-token-999.png";
        let body = json!({
            "model": "vlm",
            "messages": [{
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": secret_url}}]
            }]
        });
        let err = validate_chat_multimodal(&body, &enabled_policy(Some(4))).unwrap_err();
        assert_eq!(err.code(), "image_source_unsupported");
        assert!(!err.message().contains("secret-token-999"));
    }

    #[test]
    fn enforces_closed_grammar_roles_detail_extra_keys_and_limits() {
        // Non-user role
        let non_user = json!({
            "model": "vlm",
            "messages": [{"role": "system", "content": [{"type": "image_url", "image_url": {"url": png_uri(64, 64)}}]}]
        });
        assert_eq!(
            validate_chat_multimodal(&non_user, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "input_unsupported"
        );

        // Non-auto detail
        let high_detail = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": png_uri(64, 64), "detail": "high"}}]}]
        });
        assert_eq!(
            validate_chat_multimodal(&high_detail, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "input_unsupported"
        );

        // Extra key on part (uuid / image_embeds)
        let extra_key = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [{"type": "image_url", "uuid": "abc", "image_url": {"url": png_uri(64, 64)}}]}]
        });
        assert_eq!(
            validate_chat_multimodal(&extra_key, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "input_unsupported"
        );

        // Direct media key on message
        let bare_media = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": "hi", "image": png_uri(64, 64)}]
        });
        assert_eq!(
            validate_chat_multimodal(&bare_media, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "input_unsupported"
        );

        // Video part
        let video = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [{"type": "video_url", "video_url": {"url": "data:video/mp4;base64,AAAA"}}]}]
        });
        assert_eq!(
            validate_chat_multimodal(&video, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "input_unsupported"
        );

        // Count bound
        let too_many = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": png_uri(64, 64)}},
                {"type": "image_url", "image_url": {"url": png_uri(64, 64)}},
                {"type": "image_url", "image_url": {"url": png_uri(64, 64)}}
            ]}]
        });
        assert_eq!(
            validate_chat_multimodal(&too_many, &enabled_policy(Some(2)))
                .unwrap_err()
                .code(),
            "image_limit_exceeded"
        );
    }

    #[test]
    fn rejects_apng_cmyk_jpeg_dimensions_aspect_ratio_and_bad_mime() {
        let apng = format!(
            "data:image/png;base64,{}",
            encode_b64(&synthetic_png(64, 64, Some(b"acTL")))
        );
        let cmyk = format!(
            "data:image/jpeg;base64,{}",
            encode_b64(&synthetic_jpeg(64, 64, 0xC0, 4))
        );
        let too_small = png_uri(16, 64);
        let extreme_aspect = png_uri(2048, 32); // 64:1 > 32:1
        let jpg_alias = format!(
            "data:image/jpg;base64,{}",
            encode_b64(&synthetic_jpeg(64, 64, 0xC0, 3))
        );
        // PNG without IDAT
        let mut no_idat = Vec::new();
        no_idat.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        no_idat.extend_from_slice(&13u32.to_be_bytes());
        no_idat.extend_from_slice(b"IHDR");
        no_idat.extend_from_slice(&64u32.to_be_bytes());
        no_idat.extend_from_slice(&64u32.to_be_bytes());
        no_idat.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        no_idat.extend_from_slice(&0u32.to_be_bytes());
        no_idat.extend_from_slice(b"IEND");
        no_idat.extend_from_slice(&[0, 0, 0, 0]);
        let png_no_idat = format!("data:image/png;base64,{}", encode_b64(&no_idat));
        // PNG with trailing garbage after IEND
        let mut trailing = synthetic_png(64, 64, None);
        trailing.extend_from_slice(b"TRAILING");
        let png_trailing = format!("data:image/png;base64,{}", encode_b64(&trailing));
        // 12-bit JPEG
        let mut jpeg_12bit = synthetic_jpeg(64, 64, 0xC0, 3);
        jpeg_12bit[6] = 12;
        let jpeg_12bit_uri = format!("data:image/jpeg;base64,{}", encode_b64(&jpeg_12bit));
        for uri in [
            apng,
            cmyk,
            too_small,
            extreme_aspect,
            jpg_alias,
            png_no_idat,
            png_trailing,
            jpeg_12bit_uri,
        ] {
            let body = json!({
                "model": "vlm",
                "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": uri}}]}]
            });
            assert_eq!(
                validate_chat_multimodal(&body, &enabled_policy(Some(4)))
                    .unwrap_err()
                    .code(),
                "invalid_request"
            );
        }
    }

    #[test]
    fn enforces_aggregate_pixel_and_byte_budgets_across_multiple_images() {
        let big_px = png_uri(2048, 2048);
        let small_px = png_uri(64, 64);
        let at_limit = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": big_px}},
                {"type": "image_url", "image_url": {"url": big_px}}
            ]}]
        });
        assert!(validate_chat_multimodal(&at_limit, &enabled_policy(Some(4))).is_ok());

        let over_pixels = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": big_px}},
                {"type": "image_url", "image_url": {"url": big_px}},
                {"type": "image_url", "image_url": {"url": small_px}}
            ]}]
        });
        assert_eq!(
            validate_chat_multimodal(&over_pixels, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "invalid_request"
        );

        // Two ~3.5 MiB PNGs exceed the 6 MiB aggregate decoded image byte limit.
        let mut padded_png = Vec::new();
        padded_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        padded_png.extend_from_slice(&13u32.to_be_bytes());
        padded_png.extend_from_slice(b"IHDR");
        padded_png.extend_from_slice(&64u32.to_be_bytes());
        padded_png.extend_from_slice(&64u32.to_be_bytes());
        padded_png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        let pad_len: usize = 3_500_000;
        padded_png.extend_from_slice(&(pad_len as u32).to_be_bytes());
        padded_png.extend_from_slice(b"tEXt");
        padded_png.resize(padded_png.len() + pad_len, b'x');
        padded_png.extend_from_slice(&[0, 0, 0, 0]);
        padded_png.extend_from_slice(&1u32.to_be_bytes());
        padded_png.extend_from_slice(b"IDAT");
        padded_png.push(0);
        padded_png.extend_from_slice(&[0, 0, 0, 0]);
        padded_png.extend_from_slice(&0u32.to_be_bytes());
        padded_png.extend_from_slice(b"IEND");
        padded_png.extend_from_slice(&[0, 0, 0, 0]);
        let large_uri = format!("data:image/png;base64,{}", encode_b64(&padded_png));

        let single_ok = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": large_uri}}
            ]}]
        });
        assert!(validate_chat_multimodal(&single_ok, &enabled_policy(Some(4))).is_ok());

        let over_bytes = json!({
            "model": "vlm",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": large_uri}},
                {"type": "image_url", "image_url": {"url": large_uri}}
            ]}]
        });
        assert_eq!(
            validate_chat_multimodal(&over_bytes, &enabled_policy(Some(4)))
                .unwrap_err()
                .code(),
            "invalid_request"
        );
    }
}
