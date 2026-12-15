//! Store flat backgrounds as one pixel per block. Leave dense photos raw.
//! Slint requests a row only when its image enters the reader viewport.
use super::Pixels;
use slint::{Image, Model, ModelTracker, Rgba8Pixel};

const BLOCK: usize = 32;

pub(super) enum Strip {
    Raw(Pixels),
    Packed {
        width: u32,
        height: u32,
        solid: Vec<bool>,
        data: Vec<Rgba8Pixel>,
    },
}

impl Strip {
    pub(super) fn pack(pixels: Pixels) -> Self {
        let src = pixels.as_slice();
        let mut solid = Vec::with_capacity(src.len().div_ceil(BLOCK));
        let mut size = 0;
        for block in src.chunks(BLOCK) {
            let same = block.iter().all(|p| *p == block[0]);
            solid.push(same);
            size += if same { 1 } else { block.len() };
        }
        // Avoid extra storage and decoding for marginal savings.
        if size * 4 >= src.len() * 3 {
            return Self::Raw(pixels);
        }
        let mut data = Vec::with_capacity(size);
        for (block, same) in src.chunks(BLOCK).zip(&solid) {
            if *same {
                data.push(block[0]);
            } else {
                data.extend_from_slice(block);
            }
        }
        Self::Packed {
            width: pixels.width(),
            height: pixels.height(),
            solid,
            data,
        }
    }

    pub(super) fn pixels(&self) -> Pixels {
        match self {
            Self::Raw(pixels) => pixels.clone(),
            Self::Packed {
                width,
                height,
                solid,
                data,
            } => {
                let mut pixels = Pixels::new(*width, *height);
                let mut src = data.as_slice();
                for (block, same) in pixels.make_mut_slice().chunks_mut(BLOCK).zip(solid) {
                    if *same {
                        block.fill(src[0]);
                        src = &src[1..];
                    } else {
                        let (literal, rest) = src.split_at(block.len());
                        block.copy_from_slice(literal);
                        src = rest;
                    }
                }
                pixels
            }
        }
    }
}

pub(super) struct Strips(pub(super) Vec<Strip>);

impl Model for Strips {
    type Data = Image;

    fn row_count(&self) -> usize {
        self.0.len()
    }

    fn row_data(&self, index: usize) -> Option<Image> {
        Some(Image::from_rgba8_premultiplied(self.0.get(index)?.pixels()))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_blocks_and_partial_tail_round_trip() {
        let mut pixels = Pixels::new(333, 19);
        for (i, b) in pixels.make_mut_bytes()[128..256].iter_mut().enumerate() {
            *b = i as u8;
        }
        *pixels.make_mut_bytes().last_mut().unwrap() = 255;
        let strip = Strip::pack(pixels.clone());
        assert!(matches!(strip, Strip::Packed { .. }));
        assert_eq!(strip.pixels().as_bytes(), pixels.as_bytes());
        let model = Strips(vec![strip]);
        assert!(model.row_data(1).is_none());
        assert_eq!(model.row_data(0).unwrap().size().height, 19);
    }

    #[test]
    fn dense_pixels_stay_raw() {
        let mut pixels = Pixels::new(300, 7);
        for (i, b) in pixels.make_mut_bytes().iter_mut().enumerate() {
            *b = i as u8;
        }
        assert!(matches!(Strip::pack(pixels), Strip::Raw(_)));
    }
}
