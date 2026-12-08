public import Foundation

/// A time that does not move, for tests of anything that takes `now`.
///
/// The signing seam never reads a clock: the caller passes the time. In a test, pass
/// ``now`` from a fixed clock, and step it with ``advanced(byDays:)`` to cross a removal date.
///
/// ```swift
/// let clock = FixedClock.reference
/// let dayAfter = clock.advanced(byDays: 1)
/// print(dayAfter.now.timeIntervalSince(clock.now))   // 86400.0
/// ```
public struct FixedClock: Sendable, Equatable {
    /// The number of seconds in a UTC day.
    private static let secondsPerDay: TimeInterval = 86_400

    /// 2027-01-01T00:00:00Z as seconds since 1970.
    private static let referenceSeconds: TimeInterval = 1_798_761_600

    /// The time this clock shows.
    public let now: Date

    /// Creates a clock that shows one time.
    ///
    /// - Parameter now: The time to show.
    public init(now: Date) {
        self.now = now
    }

    /// A clock at 2027-01-01T00:00:00Z: the first instant of a UTC day, so day arithmetic is easy to read.
    public static let reference = FixedClock(now: Date(timeIntervalSince1970: referenceSeconds))

    /// A clock that shows a time some seconds later, or earlier for a negative number.
    ///
    /// - Parameter seconds: The number of seconds to move by.
    /// - Returns: A new clock; this one is unchanged.
    public func advanced(bySeconds seconds: TimeInterval) -> FixedClock {
        FixedClock(now: now.addingTimeInterval(seconds))
    }

    /// A clock that shows the same time of day some UTC days later, or earlier for a negative number.
    ///
    /// - Parameter days: The number of days to move by.
    /// - Returns: A new clock; this one is unchanged.
    public func advanced(byDays days: Int) -> FixedClock {
        advanced(bySeconds: TimeInterval(days) * Self.secondsPerDay)
    }
}
