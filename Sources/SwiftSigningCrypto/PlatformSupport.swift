/// Which ML-DSA implementation to use. Passed in where it matters, so that each branch can be
/// tested on a machine where the running platform would have chosen another.
struct PlatformSupport: Sendable, Equatable {
    /// Where ML-DSA comes from.
    enum MLDSASource: Sendable, Equatable {
        /// `MLDSA87` and `MLDSA65` in swift-crypto's `Crypto`: CryptoKit on Apple operating
        /// systems from version 26, swift-crypto's own implementation elsewhere.
        case native
        /// `_MLDSA87` and `_MLDSA65` in swift-crypto's `CryptoExtras`, compiled in only with the
        /// `BackportedMLDSA` package trait and a swift-crypto that has them.
        case backported
        /// Nowhere. ML-DSA operations throw; nothing is substituted.
        case unavailable
    }

    /// The implementation asked for.
    let mldsa: MLDSASource

    /// Whether an implementation was asked for at all.
    var hasMLDSA: Bool { mldsa != .unavailable }

    /// Whether the implementation asked for exists in this process: the platform's own on an
    /// operating system that has it, the backport in a build that carries it.
    var isUsable: Bool {
        switch mldsa {
        case .native: NativeMLDSA.isAvailable
        case .backported: BackportedMLDSA.isBuilt
        case .unavailable: false
        }
    }

    /// The platform's own ML-DSA.
    static let native = PlatformSupport(mldsa: .native)

    /// The backported ML-DSA. In a build that does not carry it this behaves as ``unavailable``.
    static let backported = PlatformSupport(mldsa: .backported)

    /// A platform without ML-DSA.
    static let unavailable = PlatformSupport(mldsa: .unavailable)

    /// Whether the platform's own ML-DSA can be used in this process.
    static var nativeIsAvailable: Bool { NativeMLDSA.isAvailable }

    /// Whether this build carries the backport: made with the trait, against a swift-crypto
    /// that has the types.
    static var backportIsBuilt: Bool { BackportedMLDSA.isBuilt }

    /// What this process uses.
    ///
    /// Native wherever it exists, including in a build that carries the backport: the
    /// operating system's implementation is the one its vendor maintains and updates, and
    /// using it keeps the backport's reach to the systems that have nothing else. The backport
    /// is chosen only on an Apple operating system before 26, and only if it was built.
    static var current: PlatformSupport {
        if nativeIsAvailable { return .native }
        if backportIsBuilt { return .backported }
        return .unavailable
    }
}
