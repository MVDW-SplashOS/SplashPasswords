//! QR codes in pictures: of the screen, from the camera or from a file.

use gtk::{gdk, prelude::*};
use zeroize::Zeroizing;

/// How light every pixel is.
pub struct Grey {
    pub width: usize,
    pub height: usize,
    pub data: Zeroizing<Vec<u8>>,
}

/// The largest picture of a file that is looked at.
const MOST: i32 = 12_000;

fn light(r: u8, g: u8, b: u8) -> u8 {
    ((r as u32 * 77 + g as u32 * 150 + b as u32 * 29) >> 8) as u8
}

impl Grey {
    pub fn of_rgb(p: &splash_v4l::picture::Rgb) -> Grey {
        let data = p.data.chunks(p.stride.max(1)).take(p.height).flat_map(|r| r[..p.width * 3].chunks_exact(3)).map(|p| light(p[0], p[1], p[2])).collect();
        Grey { width: p.width, height: p.height, data: Zeroizing::new(data) }
    }

    pub fn of_texture(t: &impl IsA<gdk::Texture>) -> Option<Grey> {
        let t = t.as_ref();
        if t.width() > MOST || t.height() > MOST {
            return None;
        }
        let (width, height) = (t.width() as usize, t.height() as usize);
        let mut all = Zeroizing::new(vec![0; width * height * 4]);
        t.download(&mut all, width * 4);
        // BGRA, multiplied by its alpha; what is behind it is white
        let data = all.chunks_exact(4).map(|p| light(p[2], p[1], p[0]).saturating_add(255 - p[3])).collect();
        Some(Grey { width, height, data: Zeroizing::new(data) })
    }

    fn inverted(&self) -> Grey {
        Grey { width: self.width, height: self.height, data: Zeroizing::new(self.data.iter().map(|b| 255 - b).collect()) }
    }

    fn half(&self) -> Grey {
        let (w, h) = (self.width / 2, self.height / 2);
        let at = |x: usize, y: usize| self.data[y * self.width + x] as u32;
        let data = (0..h).flat_map(|y| (0..w).map(move |x| (x * 2, y * 2))).map(|(x, y)| ((at(x, y) + at(x + 1, y) + at(x, y + 1) + at(x + 1, y + 1)) / 4) as u8).collect();
        Grey { width: w, height: h, data: Zeroizing::new(data) }
    }

    fn double(&self) -> Grey {
        let (w, h) = (self.width * 2, self.height * 2);
        let data = (0..h).flat_map(|y| (0..w).map(move |x| (x / 2, y / 2))).map(|(x, y)| self.data[y * self.width + x]).collect();
        Grey { width: w, height: h, data: Zeroizing::new(data) }
    }
}

fn once(p: &Grey) -> Vec<Zeroizing<String>> {
    if p.width < 21 || p.height < 21 {
        return Vec::new();
    }
    // (a picture that it stumbles over is one without a code)
    std::panic::catch_unwind(|| {
        let mut p = rqrr::PreparedImage::prepare_from_greyscale(p.width, p.height, |x, y| p.data[y * p.width + x]);
        p.detect_grids().iter().filter_map(|g| g.decode().ok()).map(|(_, t)| Zeroizing::new(t)).collect()
    })
    .unwrap_or_default()
}

/// What the QR codes in it say. This can take a moment for a large picture.
pub fn read(p: &Grey) -> Vec<Zeroizing<String>> {
    let mut all = once(p);
    // (websites that are dark)
    all.extend(once(&p.inverted()));
    if all.is_empty() && p.width.min(p.height) >= 900 {
        // (the noise of a photo)
        all = once(&p.half());
    }
    if all.is_empty() && p.width.max(p.height) <= 1000 {
        all = once(&p.double());
    }
    let mut seen: Vec<Zeroizing<String>> = Vec::new();
    for t in all {
        if !seen.contains(&t) {
            seen.push(t);
        }
    }
    seen
}

/// For a camera, that has a next picture soon.
pub fn glance(p: &Grey) -> Vec<Zeroizing<String>> {
    once(p)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A QR code of `dot` pixels a point, with its white edge.
    pub fn drawn(text: &str, dot: usize) -> Grey {
        let q = qrcode::QrCode::new(text).unwrap();
        let n = q.width();
        let c = q.to_colors();
        let side = (n + 8) * dot;
        let data = (0..side * side)
            .map(|i| {
                let (x, y) = ((i % side) / dot, (i / side) / dot);
                let dark = (4..n + 4).contains(&x) && (4..n + 4).contains(&y) && c[(y - 4) * n + x - 4] == qrcode::Color::Dark;
                if dark { 20 } else { 240 }
            })
            .collect();
        Grey { width: side, height: side, data: Zeroizing::new(data) }
    }

    #[test]
    fn reads() {
        let text = "otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A";
        let is = |g: &Grey| {
            let all = read(g);
            all.len() == 1 && *all[0] == text
        };
        for dot in [1, 2, 3, 5, 9] {
            assert!(is(&drawn(text, dot)), "{dot}");
        }
        assert!(is(&drawn(text, 4).inverted()));
        // a monitor that is turned or mirrored
        let mut g = drawn(text, 4);
        let w = g.width;
        g.data.chunks_exact_mut(w).for_each(<[u8]>::reverse);
        assert!(is(&g));
        g.data.reverse();
        assert!(is(&g));
        // two next to each other
        let (a, b) = (drawn(text, 3), drawn("another one", 3));
        let w = a.width + b.width;
        let data = (0..a.height * w).map(|i| (i % w, i / w)).map(|(x, y)| if x < a.width { a.data[y * a.width + x] } else if y < b.height { b.data[y * b.width + x - a.width] } else { 240 }).collect();
        assert_eq!(read(&Grey { width: w, height: a.height, data: Zeroizing::new(data) }).len(), 2);
        assert!(read(&Grey { width: 200, height: 100, data: Zeroizing::new(vec![128; 20_000]) }).is_empty());
        assert!(read(&Grey { width: 0, height: 0, data: Zeroizing::default() }).is_empty());
    }
}
