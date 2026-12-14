// swift-tools-version:5.9

import PackageDescription

let package = Package(
  name: "tauri-plugin-echo-proxy",
  platforms: [
    .macOS(.v14),
    .iOS(.v17),
  ],
  products: [
    .library(
      name: "tauri-plugin-echo-proxy",
      type: .static,
      targets: ["tauri-plugin-echo-proxy"]
    )
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "tauri-plugin-echo-proxy",
      dependencies: [
        .byName(name: "Tauri")
      ],
      path: "Sources"
    )
  ]
)
