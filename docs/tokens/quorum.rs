struct Mask(u8);

impl Mask {
    fn admit(self) -> bool {
        self.0 < 8 && self.0.count_ones() >= 2
    }
}

#[test]
fn vectors() {
    assert_eq!(
        [0, 1, 3, 5, 7, 13].map(|bits| Mask(bits).admit()),
        [false, false, true, true, true, false]
    );
}
