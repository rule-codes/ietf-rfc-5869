extension IETF.RFC.`5869` {

    public enum Error: Swift.Error, Hashable {

        case length(Cardinal)

        case hashOutputLength(Int)
    }
}
