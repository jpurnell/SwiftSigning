/// A JWS `typ`: a media type, compared the way RFC 7515 section 4.1.9 says.
///
/// A JWS has no context label, and its signature covers the header, so `typ` is what tells a
/// DPoP proof from a request object, or an access token from an ID token (RFC 8725 section 3.11).
/// The same rules apply to the type a caller expects and to the type a token carries:
///
/// | Rule | Source |
/// |------|--------|
/// | A value with no `/` is read as if `application/` were in front of it | RFC 7515 4.1.9 |
/// | Type and subtype are compared without regard to ASCII case | RFC 7515 4.1.9 |
/// | A value with parameters (`;`) is never equal to anything this package can expect | parameter values are case sensitive; nothing here uses one |
/// | A name outside the grammar of RFC 6838 section 4.2 is never equal to anything | empty, non-ASCII, space, more than one `/`, over 127 characters, a first character that is not a letter or digit |
///
/// So `dpop+jwt`, `DPoP+JWT` and `application/dpop+jwt` are one type. A value this package cannot
/// compare is kept, equals only another such value, and matches no token: an expectation that
/// cannot be represented refuses everything.
public struct JWSType: Sendable, Hashable {
    /// The most characters in the type or the subtype (RFC 6838 section 4.2).
    private static let maximumNameLength = 127

    /// Everything that is accepted in a name after its first character, besides letters and digits.
    private static let nameCharacters = Set("!#$&-^_.+".utf8)

    private let normalised: String?

    /// Reads a media type as written in a header or in code.
    ///
    /// - Parameter mediaType: `"dpop+jwt"`, `"DPoP+JWT"` and `"application/dpop+jwt"` are equal.
    public init(_ mediaType: String) {
        self.normalised = Self.normalise(mediaType)
    }

    /// `application/jwt`: the generic type RFC 7519 section 5.1 describes, and what a signer that
    /// predates explicit typing writes.
    public static let jwt = JWSType("JWT")

    /// The normal form, lower case with `application/` first, or `nil` if the value could not be compared.
    public var mediaType: String? { normalised }

    private static func normalise(_ text: String) -> String? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= JOSEHeader.maximumTextLength, bytes.allSatisfy({ $0 < 0x80 }) else { return nil }
        let parts = bytes.split(separator: UInt8(ascii: "/"), maxSplits: 2, omittingEmptySubsequences: false)
        let names: [[UInt8]]
        switch parts.count {
        case 1: names = [Array("application".utf8), Array(parts[0])]
        case 2: names = [Array(parts[0]), Array(parts[1])]
        default: return nil
        }
        guard names.allSatisfy(isRestrictedName) else { return nil }
        let lowered = names.map { String(decoding: $0.map(lower), as: UTF8.self) }
        return lowered[0] + "/" + lowered[1]
    }

    /// `restricted-name` of RFC 6838 section 4.2.
    private static func isRestrictedName(_ name: [UInt8]) -> Bool {
        guard let first = name.first, name.count <= maximumNameLength, isAlphanumeric(first) else { return false }
        return name.dropFirst().allSatisfy { isAlphanumeric($0) || nameCharacters.contains($0) }
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }

    private static func lower(_ byte: UInt8) -> UInt8 {
        (0x41...0x5A).contains(byte) ? byte + 0x20 : byte
    }
}

/// What a verifier accepts as the `typ` of a token. A token of any other type, or with none, is refused.
///
/// There is no spelling of "any type", and passing nothing is not one: a verifier is told what
/// kind of token it expects, so that a good signature over another kind of token is not accepted.
public struct JWSTypeRequirement: Sendable, Hashable, ExpressibleByStringLiteral {
    private let types: Set<JWSType>
    private let acceptsUntyped: Bool

    /// Exactly this type. A token with no `typ` is refused.
    public static func exactly(_ type: JWSType) -> JWSTypeRequirement {
        JWSTypeRequirement([type])
    }

    /// Tokens that must have no `typ`, for a counterparty's format that does not use one (an APNs
    /// provider token, RFC 7515 appendix A.3). A token that has a `typ` is refused.
    public static let untyped = JWSTypeRequirement([], orUntyped: true)

    /// Any of these types, and optionally no type.
    ///
    /// For a migration only: a set larger than one, or `orUntyped`, says that two kinds of token
    /// cannot be told apart by this check. An empty set with `orUntyped: false` accepts nothing.
    ///
    /// - Parameters:
    ///   - types: The types to accept.
    ///   - orUntyped: Whether a token with no `typ` is also accepted.
    public init(_ types: Set<JWSType>, orUntyped: Bool = false) {
        self.types = types
        self.acceptsUntyped = orUntyped
    }

    /// `expectedType: "dpop+jwt"` means `.exactly(JWSType("dpop+jwt"))`.
    public init(stringLiteral value: String) {
        self.init([JWSType(value)])
    }

    /// Whether a token's `typ` header value, or its absence, is one this requirement accepts.
    func accepts(_ typ: String?) -> Bool {
        guard let typ else { return acceptsUntyped }
        let candidate = JWSType(typ)
        return candidate.mediaType != nil && types.contains(candidate)
    }
}
