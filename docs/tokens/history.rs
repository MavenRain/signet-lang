struct Member(u8);

#[derive(Debug, PartialEq)]
struct Mask(u8);

impl Mask {
    fn observe(self, first: Member, last: Member) -> (Self, bool) {
        let seen = self.0 | (1 << first.0);
        let bit = 1 << last.0;
        (Self(seen | bit), seen & bit != 0)
    }
}

#[test]
fn vectors() {
    let inputs = [(0, 1), (1, 0), (1, 2), (2, 2)];
    assert_eq!(
        inputs.map(|(a, b)| Mask(1).observe(Member(a), Member(b))),
        [
            (Mask(3), false),
            (Mask(3), true),
            (Mask(7), false),
            (Mask(5), true),
        ]
    );
}
