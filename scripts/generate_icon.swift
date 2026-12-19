import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count > 1 else {
    fputs("Usage: generate_icon <output-dir>\n", stderr)
    exit(1)
}

let outputDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)

func renderIcon(pixelSize: Int) -> Data? {
    let size = CGFloat(pixelSize)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else { return nil }

    NSGraphicsContext.saveGraphicsState()
    guard let ctx = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext

    cg.clear(CGRect(x: 0, y: 0, width: size, height: size))

    // macOS squircle inset
    let inset = size * 0.08
    let rect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let cornerRadius = rect.width * 0.225
    let squircle = CGPath(roundedRect: rect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Subtle outer drop shadow
    cg.saveGState()
    cg.setShadow(offset: CGSize(width: 0, height: -size * 0.02), blur: size * 0.04, color: NSColor.black.withAlphaComponent(0.32).cgColor)
    cg.addPath(squircle)
    cg.setFillColor(NSColor(red: 0.11, green: 0.22, blue: 0.54, alpha: 1.0).cgColor)
    cg.fillPath()
    cg.restoreGState()

    // Clip to squircle and paint deep cobalt-indigo gradient
    cg.saveGState()
    cg.addPath(squircle)
    cg.clip()

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let colors = [
        NSColor(red: 0.16, green: 0.38, blue: 0.92, alpha: 1.0).cgColor,
        NSColor(red: 0.09, green: 0.19, blue: 0.52, alpha: 1.0).cgColor
    ] as CFArray
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: colors, locations: [0.0, 1.0]) {
        cg.drawLinearGradient(
            gradient,
            start: CGPoint(x: size * 0.5, y: rect.maxY),
            end: CGPoint(x: size * 0.5, y: rect.minY),
            options: []
        )
    }

    // Subtle top specular highlight
    let highlightColors = [
        NSColor.white.withAlphaComponent(0.18).cgColor,
        NSColor.white.withAlphaComponent(0.0).cgColor
    ] as CFArray
    if let highlight = CGGradient(colorsSpace: colorSpace, colors: highlightColors, locations: [0.0, 1.0]) {
        cg.drawRadialGradient(
            highlight,
            startCenter: CGPoint(x: size * 0.5, y: rect.maxY - rect.height * 0.08),
            startRadius: 0,
            endCenter: CGPoint(x: size * 0.5, y: rect.maxY - rect.height * 0.08),
            endRadius: rect.width * 0.65,
            options: []
        )
    }

    // Precision medical shield silhouette
    let cx = size * 0.5
    let cy = size * 0.5
    let sw = rect.width * 0.48
    let sh = rect.height * 0.56

    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: cx, y: cy + sh * 0.50))
    shield.addLine(to: CGPoint(x: cx + sw * 0.50, y: cy + sh * 0.34))
    shield.addCurve(
        to: CGPoint(x: cx, y: cy - sh * 0.50),
        control1: CGPoint(x: cx + sw * 0.50, y: cy - sh * 0.05),
        control2: CGPoint(x: cx + sw * 0.24, y: cy - sh * 0.37)
    )
    shield.addCurve(
        to: CGPoint(x: cx - sw * 0.50, y: cy + sh * 0.34),
        control1: CGPoint(x: cx - sw * 0.24, y: cy - sh * 0.37),
        control2: CGPoint(x: cx - sw * 0.50, y: cy - sh * 0.05)
    )
    shield.closeSubpath()

    cg.saveGState()
    cg.setShadow(offset: CGSize(width: 0, height: -size * 0.015), blur: size * 0.035, color: NSColor.black.withAlphaComponent(0.25).cgColor)
    cg.addPath(shield)
    cg.setFillColor(NSColor.white.withAlphaComponent(0.95).cgColor)
    cg.fillPath()
    cg.restoreGState()

    // ECG pulse line carved in cobalt blue inside the shield
    let pulse = CGMutablePath()
    pulse.move(to: CGPoint(x: cx - sw * 0.33, y: cy + sh * 0.02))
    pulse.addLine(to: CGPoint(x: cx - sw * 0.16, y: cy + sh * 0.02))
    pulse.addLine(to: CGPoint(x: cx - sw * 0.08, y: cy + sh * 0.18))
    pulse.addLine(to: CGPoint(x: cx + sw * 0.02, y: cy - sh * 0.18))
    pulse.addLine(to: CGPoint(x: cx + sw * 0.11, y: cy + sh * 0.10))
    pulse.addLine(to: CGPoint(x: cx + sw * 0.18, y: cy + sh * 0.02))
    pulse.addLine(to: CGPoint(x: cx + sw * 0.33, y: cy + sh * 0.02))

    cg.addPath(pulse)
    cg.setStrokeColor(NSColor(red: 0.13, green: 0.31, blue: 0.80, alpha: 1.0).cgColor)
    cg.setLineWidth(max(2.0, size * 0.042))
    cg.setLineCap(.round)
    cg.setLineJoin(.round)
    cg.strokePath()

    // Subtle inner squircle border
    cg.addPath(squircle)
    cg.setStrokeColor(NSColor.white.withAlphaComponent(0.22).cgColor)
    cg.setLineWidth(max(1.0, size * 0.008))
    cg.strokePath()

    cg.restoreGState()
    NSGraphicsContext.restoreGraphicsState()

    return rep.representation(using: .png, properties: [:])
}

struct IconSpec {
    let filename: String
    let size: String
    let scale: String
    let pixels: Int
}

let specs: [IconSpec] = [
    IconSpec(filename: "icon_16x16.png", size: "16x16", scale: "1x", pixels: 16),
    IconSpec(filename: "icon_16x16@2x.png", size: "16x16", scale: "2x", pixels: 32),
    IconSpec(filename: "icon_32x32.png", size: "32x32", scale: "1x", pixels: 32),
    IconSpec(filename: "icon_32x32@2x.png", size: "32x32", scale: "2x", pixels: 64),
    IconSpec(filename: "icon_128x128.png", size: "128x128", scale: "1x", pixels: 128),
    IconSpec(filename: "icon_128x128@2x.png", size: "128x128", scale: "2x", pixels: 256),
    IconSpec(filename: "icon_256x256.png", size: "256x256", scale: "1x", pixels: 256),
    IconSpec(filename: "icon_256x256@2x.png", size: "256x256", scale: "2x", pixels: 512),
    IconSpec(filename: "icon_512x512.png", size: "512x512", scale: "1x", pixels: 512),
    IconSpec(filename: "icon_512x512@2x.png", size: "512x512", scale: "2x", pixels: 1024),
]

var imagesJSON: [[String: String]] = []
for spec in specs {
    if let data = renderIcon(pixelSize: spec.pixels) {
        try data.write(to: outputDir.appendingPathComponent(spec.filename))
        imagesJSON.append([
            "filename": spec.filename,
            "idiom": "mac",
            "scale": spec.scale,
            "size": spec.size,
        ])
    }
}

let contents: [String: Any] = [
    "images": imagesJSON,
    "info": ["author": "xcode", "version": 1],
]
let jsonData = try JSONSerialization.data(withJSONObject: contents, options: [.prettyPrinted, .sortedKeys])
try jsonData.write(to: outputDir.appendingPathComponent("Contents.json"))
print("Generated \(specs.count) icon assets in \(outputDir.path)")
