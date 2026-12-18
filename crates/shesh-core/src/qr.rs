use image::{GrayImage, RgbaImage};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum QrError {
    #[error("image_decode_failed")]
    ImageDecode,
}

fn decode_luma(luma: GrayImage) -> Vec<String> {
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let mut out = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            out.push(content);
        }
    }
    out
}

pub fn decode_qr_from_bytes(bytes: &[u8]) -> Result<Vec<String>, QrError> {
    let img = image::load_from_memory(bytes).map_err(|_| QrError::ImageDecode)?;
    Ok(decode_luma(img.to_luma8()))
}

pub fn decode_qr_from_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<String>, QrError> {
    let buf = RgbaImage::from_raw(width, height, rgba.to_vec()).ok_or(QrError::ImageDecode)?;
    let luma = image::DynamicImage::ImageRgba8(buf).to_luma8();
    Ok(decode_luma(luma))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use image::Luma;
    use qrcode::{Color, QrCode};

    fn qr_gray(payload: &str) -> GrayImage {
        const SCALE: u32 = 8;
        const QUIET: u32 = 4;
        let code = QrCode::new(payload.as_bytes()).unwrap();
        let w = code.width();
        let colors = code.to_colors();
        let dim = (w as u32 + QUIET * 2) * SCALE;
        let mut img = GrayImage::from_pixel(dim, dim, Luma([255]));
        for y in 0..w {
            for x in 0..w {
                if colors[y * w + x] != Color::Dark {
                    continue;
                }
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        let px = (x as u32 + QUIET) * SCALE + dx;
                        let py = (y as u32 + QUIET) * SCALE + dy;
                        img.put_pixel(px, py, Luma([0]));
                    }
                }
            }
        }
        img
    }

    pub(crate) fn qr_png_bytes(payload: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        image::DynamicImage::ImageLuma8(qr_gray(payload))
            .write_to(
                &mut std::io::Cursor::new(&mut bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        bytes
    }

    #[test]
    fn roundtrip_decode_from_png_bytes() {
        let payload =
            "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let png = qr_png_bytes(payload);
        let decoded = decode_qr_from_bytes(&png).unwrap();
        assert_eq!(decoded, vec![payload.to_string()]);
    }

    #[test]
    fn roundtrip_decode_from_rgba() {
        let payload = "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQ&period=30";
        let gray = qr_gray(payload);
        let (w, h) = (gray.width(), gray.height());
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for p in gray.pixels() {
            let v = p.0[0];
            rgba.extend_from_slice(&[v, v, v, 255]);
        }
        let decoded = decode_qr_from_rgba(w, h, &rgba).unwrap();
        assert_eq!(decoded, vec![payload.to_string()]);
    }

    #[test]
    fn blank_image_yields_no_payloads() {
        let white = image::DynamicImage::ImageLuma8(GrayImage::from_pixel(64, 64, Luma([255])));
        let mut bytes = Vec::new();
        white
            .write_to(
                &mut std::io::Cursor::new(&mut bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        assert!(decode_qr_from_bytes(&bytes).unwrap().is_empty());
    }

    #[test]
    fn garbage_bytes_error() {
        assert!(matches!(
            decode_qr_from_bytes(&[0, 1, 2, 3, 4, 5]),
            Err(QrError::ImageDecode)
        ));
    }
}
