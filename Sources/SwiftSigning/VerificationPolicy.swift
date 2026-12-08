public import Foundation

/// What a verifier accepts: the allowed algorithms, and when each interim one stops.
///
/// An algorithm that is not in ``allowed`` never verifies. An interim algorithm
/// (``SignatureAlgorithm/isInterim``) can only be allowed together with a removal date, so
/// "temporarily" always has an end written down.
///
/// ## The removal date
///
/// `interimUntil[algorithm]` is the last day the algorithm verifies, as a UTC calendar day:
/// the algorithm verifies up to the last instant of the UTC day that contains the date, and
/// is refused from 00:00:00 UTC the next day. The time of day within the date is ignored.
///
/// ```swift
/// let lastDay = Date(timeIntervalSince1970: 1_798_761_600)        // 2027-01-01T00:00:00Z
/// let policy = VerificationPolicy.postQuantum(acceptingES384Through: lastDay)
///
/// let lastSecond = lastDay.addingTimeInterval(86_399)
/// try policy.check(.ecdsaP384SHA384, now: lastSecond)             // still verifies
///
/// let nextDay = lastDay.addingTimeInterval(86_400)
/// let refused = (try? policy.check(.ecdsaP384SHA384, now: nextDay)) == nil
/// print(refused)                                                  // true
/// ```
public struct VerificationPolicy: Sendable, Equatable {
    /// The number of seconds in a UTC day. Unix time has no leap seconds, so this is exact.
    private static let secondsPerDay: TimeInterval = 86_400

    /// The algorithms that may verify.
    public let allowed: Set<SignatureAlgorithm>

    /// For each algorithm with a removal date, the last UTC day it verifies.
    public let interimUntil: [SignatureAlgorithm: Date]

    /// Creates a policy.
    ///
    /// - Parameters:
    ///   - allowed: The algorithms that may verify.
    ///   - interimUntil: Removal dates. Every interim algorithm in `allowed` needs one. A date for
    ///     an algorithm that is not in `allowed` does not allow it. A date for a post-quantum
    ///     algorithm is honoured too.
    /// - Throws: ``SigningError/interimAlgorithmRequiresRemovalDate(_:)`` if an interim algorithm
    ///   is allowed without a date.
    public init(
        allowed: Set<SignatureAlgorithm>,
        interimUntil: [SignatureAlgorithm: Date] = [:]
    ) throws(SigningError) {
        // In declaration order, so that the algorithm the error names does not depend on set order.
        for algorithm in SignatureAlgorithm.allCases where allowed.contains(algorithm) && algorithm.isInterim {
            guard interimUntil[algorithm] != nil else {
                throw SigningError.interimAlgorithmRequiresRemovalDate(algorithm)
            }
        }
        self.init(checkedAllowed: allowed, interimUntil: interimUntil)
    }

    /// For the presets, whose contents satisfy the rule by construction.
    private init(checkedAllowed allowed: Set<SignatureAlgorithm>, interimUntil: [SignatureAlgorithm: Date]) {
        self.allowed = allowed
        self.interimUntil = interimUntil
    }

    /// ML-DSA-87 and nothing else.
    public static let postQuantumOnly = VerificationPolicy(checkedAllowed: [.mldsa87], interimUntil: [:])

    /// ML-DSA-87, plus ES384 until a removal date.
    ///
    /// - Parameter lastDay: The last UTC day an ES384 signature verifies.
    /// - Returns: A policy that never contains RSA-PSS.
    public static func postQuantum(acceptingES384Through lastDay: Date) -> VerificationPolicy {
        VerificationPolicy(
            checkedAllowed: [.mldsa87, .ecdsaP384SHA384],
            interimUntil: [.ecdsaP384SHA384: lastDay]
        )
    }

    /// Checks one algorithm against the policy at a given time.
    ///
    /// - Parameters:
    ///   - algorithm: The algorithm a value names.
    ///   - now: The time at which the removal date is judged. This package never reads a clock.
    /// - Throws: ``SigningError/algorithmNotAllowed(_:)`` if the algorithm is not in ``allowed``;
    ///   ``SigningError/interimAlgorithmExpired(_:)`` if its removal date has passed, or if either
    ///   time is not a number.
    public func check(_ algorithm: SignatureAlgorithm, now: Date) throws(SigningError) {
        guard allowed.contains(algorithm) else { throw SigningError.algorithmNotAllowed(algorithm) }
        guard let lastDay = interimUntil[algorithm] else { return }
        // A comparison with NaN is false, so a time that is not a number is refused here.
        guard Self.utcDay(of: now) <= Self.utcDay(of: lastDay) else {
            throw SigningError.interimAlgorithmExpired(algorithm)
        }
    }

    /// The number of whole UTC days from the Unix epoch to `date`, rounded toward the past.
    private static func utcDay(of date: Date) -> Double {
        (date.timeIntervalSince1970 / secondsPerDay).rounded(.down)
    }
}
