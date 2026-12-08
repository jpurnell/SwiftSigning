/// What the running platform provides. Passed in where it matters, so that the behaviour on a
/// platform without ML-DSA can be tested on a platform that has it.
struct PlatformSupport: Sendable, Equatable {
    /// Whether swift-crypto has `MLDSA87` and `MLDSA65` here.
    let hasMLDSA: Bool

    /// A platform without ML-DSA.
    static let unavailable = PlatformSupport(hasMLDSA: false)

    /// The platform this process is running on.
    ///
    /// On Apple platforms swift-crypto re-exports CryptoKit, whose ML-DSA types begin at
    /// version 26 of each operating system. Elsewhere swift-crypto carries its own, and this
    /// check is always true.
    static var current: PlatformSupport {
        if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) {
            return PlatformSupport(hasMLDSA: true)
        }
        return .unavailable
    }
}
