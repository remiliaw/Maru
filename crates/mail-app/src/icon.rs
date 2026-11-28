pub fn pixels(size: u32) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (x, y) = (x * 32 / size, y * 32 / size);
            let color = if !(2..30).contains(&x) || !(2..30).contains(&y) {
                [0, 0, 0, 0]
            } else if (7..25).contains(&x)
                && (10..23).contains(&y)
                && y != 10 + x.abs_diff(16).abs_diff(9) / 2
            {
                [255, 255, 255, 255]
            } else {
                [34, 105, 203, 255]
            };
            rgba.extend(color);
        }
    }
    rgba
}
