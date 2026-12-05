// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Solution",
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "3.10.0"),
        .package(url: "https://github.com/apple/swift-certificates.git", exact: "1.6.1"),
        .package(url: "https://github.com/apple/swift-nio-ssl.git", exact: "2.29.0"),
        .package(url: "https://github.com/swift-server/async-http-client.git", exact: "1.24.0"),
        .package(url: "https://github.com/vapor/jwt-kit.git", exact: "5.1.1")
    ],
    targets: [
        .executableTarget(name: "Solution", dependencies: [.product(name: "Crypto", package: "swift-crypto"), .product(name: "_CryptoExtras", package: "swift-crypto"), .product(name: "X509", package: "swift-certificates"), .product(name: "NIOSSL", package: "swift-nio-ssl"), .product(name: "AsyncHTTPClient", package: "async-http-client"), .product(name: "JWTKit", package: "jwt-kit")])
    ]
)
