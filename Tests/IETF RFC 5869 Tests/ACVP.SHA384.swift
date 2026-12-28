extension ACVP {
    enum SHA384 {}
}

extension ACVP.SHA384 {

    static let samples: [ACVP.Derivation] = [
        samples01,
        samples02,
        samples03,
        samples04,
        samples05,
        samples06,
        samples07,
        samples08,
    ].flatMap { $0 }
}
