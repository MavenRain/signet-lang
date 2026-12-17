#[derive(Debug, PartialEq)]
struct Residue(u128);

impl Residue {
    fn combine(self, other: Self) -> (Self, Self) {
        const P: u128 = 18446744069414584321;
        (Self((self.0 + other.0) % P), Self((self.0 * other.0) % P))
    }
}

#[test]
fn vectors() {
    let inputs = [
        (0, 7),
        (18446744069414584320, 18446744069414584320),
        (4294967296, 4294967296),
    ];
    assert_eq!(
        inputs.map(|(a, b)| Residue(a).combine(Residue(b))),
        [
            (Residue(7), Residue(0)),
            (Residue(18446744069414584319), Residue(1)),
            (Residue(8589934592), Residue(4294967295)),
        ]
    );
}
