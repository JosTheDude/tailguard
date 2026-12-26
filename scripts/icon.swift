// Draws the app icon. Regenerate Resources/AppIcon.icns and docs/icon.png with: swift scripts/icon.swift
import AppKit

// The mark: a shield with two tunnels, one passing through and one staying inside.
func render(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current!.cgContext.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)

    let body = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowColor = .black.withAlphaComponent(0.35)
    shadow.shadowOffset = NSSize(width: 0, height: -12)
    shadow.shadowBlurRadius = 24
    shadow.set()
    NSColor.black.setFill()
    body.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting: NSColor(srgbRed: 0.16, green: 0.19, blue: 0.24, alpha: 1), ending: NSColor(srgbRed: 0.07, green: 0.08, blue: 0.11, alpha: 1))!.draw(in: body, angle: -90)

    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: 512, y: 790))
    shield.curve(to: NSPoint(x: 742, y: 700), controlPoint1: NSPoint(x: 585, y: 735), controlPoint2: NSPoint(x: 660, y: 705))
    shield.curve(to: NSPoint(x: 512, y: 235), controlPoint1: NSPoint(x: 760, y: 480), controlPoint2: NSPoint(x: 680, y: 310))
    shield.curve(to: NSPoint(x: 282, y: 700), controlPoint1: NSPoint(x: 344, y: 310), controlPoint2: NSPoint(x: 264, y: 480))
    shield.curve(to: NSPoint(x: 512, y: 790), controlPoint1: NSPoint(x: 364, y: 705), controlPoint2: NSPoint(x: 439, y: 735))
    shield.close()
    NSColor.white.setFill()
    shield.fill()

    for (y, from, to, color) in [(CGFloat(590), CGFloat(392), CGFloat(632), NSColor(srgbRed: 0.07, green: 0.08, blue: 0.11, alpha: 1)),
                                 (CGFloat(460), CGFloat(432), CGFloat(592), NSColor(srgbRed: 0.13, green: 0.68, blue: 0.42, alpha: 1))] {
        let line = NSBezierPath()
        line.move(to: NSPoint(x: from, y: y))
        line.line(to: NSPoint(x: to, y: y))
        line.lineWidth = 64
        line.lineCapStyle = .round
        color.setStroke()
        line.stroke()
    }
    return rep.representation(using: .png, properties: [:])!
}

let set = FileManager.default.temporaryDirectory.appendingPathComponent("Tailguard.iconset")
try? FileManager.default.removeItem(at: set)
try FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    try render(size).write(to: set.appendingPathComponent("icon_\(size)x\(size).png"))
    try render(size * 2).write(to: set.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
try render(256).write(to: URL(fileURLWithPath: "docs/icon.png"))
let p = try Process.run(URL(fileURLWithPath: "/usr/bin/iconutil"), arguments: ["-c", "icns", set.path, "-o", "Resources/AppIcon.icns"])
p.waitUntilExit()
exit(p.terminationStatus)
