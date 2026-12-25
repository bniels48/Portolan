// Draws the app icon: a chart grid with one lit harbour. Usage: swift icon.swift <out.png>
import AppKit
let size = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4,
                           hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let tile = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
NSGradient(starting: NSColor(red: 0.04, green: 0.20, blue: 0.26, alpha: 1), ending: NSColor(red: 0.07, green: 0.42, blue: 0.45, alpha: 1))!.draw(in: tile, angle: 90)
let lit: [Int: CGFloat] = [1: 0.55, 5: 0.8, 8: 0.55, 11: 0.9, 15: 0.6, 18: 0.8, 21: 0.5, 23: 0.75]
for i in 0..<25 {
    let box = NSRect(x: 212 + CGFloat(i % 5) * 124, y: 212 + CGFloat(i / 5) * 124, width: 104, height: 104)
    let color = i == 12 ? NSColor(red: 1, green: 0.66, blue: 0.25, alpha: 1)
        : lit[i].map { NSColor(red: 0.55, green: 0.92, blue: 0.88, alpha: $0) } ?? NSColor(white: 1, alpha: 0.10)
    color.setFill()
    NSBezierPath(roundedRect: box, xRadius: 24, yRadius: 24).fill()
}
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
