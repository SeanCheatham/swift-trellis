import Foundation
import P2PCore
import P2PRelayServer
import P2PTransport
import P2PTraversal

@main
struct RelayMain {
    static func main() async {
        let code = await run()
        if code != 0 { exit(Int32(code)) }
    }

    static func run() async -> Int {
        let arguments = Arguments(CommandLine.arguments)
        if arguments.flag("help") || arguments.values.count == 1 {
            print(help)
            return arguments.values.count == 1 ? 2 : 0
        }
        guard arguments.values.dropFirst().first == "serve" else {
            FileHandle.standardError.write(Data("Unknown command.\n\(help)\n".utf8))
            return 2
        }
        let host = arguments.option("host") ?? "0.0.0.0"
        guard let quicPort = UInt16(arguments.option("quic-port") ?? "4433"),
              let reflectPort = UInt16(arguments.option("reflect-port") ?? "3478") else {
            FileHandle.standardError.write(Data("Ports must be integers.\n  p2p-relay serve --quic-port 4433 --reflect-port 3478\n".utf8))
            return 2
        }
        if arguments.flag("dry-run") {
            print("dry-run")
            print("quic \(host):\(quicPort)")
            print("reflect \(host):\(reflectPort)")
            return 0
        }
        do {
            let relay = RelayServer(limits: .default)
            let tls = try EphemeralTLSIdentity.make()
            let listener = try await QUICListener.listen(port: quicPort, identity: tls, limits: .default)
            let bound = await listener.port
            print("quic \(host):\(bound)")
            print("reflect \(host):\(reflectPort)")
            Task { await reflect(port: reflectPort) }
            while true {
                let link = try await listener.accept()
                Task {
                    do {
                        guard let quic = link as? QUICLink else {
                            await link.close()
                            return
                        }
                        let inbound = try await quic.nextInbound()
                        let binding = try await quic.channelBinding()
                        await relay.attach(inbound.channel, binding: binding, observed: quic.remoteAddress())
                    } catch {
                        await link.close()
                    }
                }
            }
        } catch {
            FileHandle.standardError.write(Data("\(error)\n".utf8))
            return 1
        }
    }

    static func reflect(port: UInt16) async {
        do {
            let socket = try await SystemDatagramSocket.bind(port: port)
            while true {
                let datagram = try await socket.receive()
                guard datagram.payload.count >= 16, datagram.payload.prefix(4) == Reflector.magic else { continue }
                let transaction = datagram.payload.subdata(in: 4..<16)
                guard let response = Reflector.response(transaction: transaction, observed: datagram.source) else { continue }
                try? await socket.send(response, to: datagram.source)
            }
        } catch {
            FileHandle.standardError.write(Data("reflector stopped: \(error)\n".utf8))
        }
    }

    static let help = """
    p2p-relay — self-hosted Trellis relay and UDP reflector

    Usage:
      p2p-relay serve [--host <address>] [--quic-port <port>] [--reflect-port <port>] [--dry-run]
      p2p-relay --help

    Options:
      --host          Address to print in status lines (default: 0.0.0.0)
      --quic-port     QUIC port for relay circuits (default: 4433)
      --reflect-port  UDP port that echoes the observed address (default: 3478)
      --dry-run       Print the bind plan and exit

    The relay forwards opaque bytes. It cannot read the ML-DSA session inside a circuit.

    Examples:
      p2p-relay serve --dry-run
      p2p-relay serve --host 0.0.0.0 --quic-port 4433 --reflect-port 3478
    """
}

struct Arguments {
    var values: [String]
    init(_ values: [String]) { self.values = values }

    func flag(_ name: String) -> Bool { values.contains("--\(name)") }

    func option(_ name: String) -> String? {
        guard let index = values.firstIndex(of: "--\(name)"), values.indices.contains(values.index(after: index)) else {
            return nil
        }
        let value = values[values.index(after: index)]
        return value.hasPrefix("--") ? nil : value
    }
}
