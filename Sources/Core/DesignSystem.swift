import SwiftUI

enum Severity: String, Codable, Sendable, Comparable {
    case safe
    case info
    case warning
    case critical

    static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rank < rhs.rank
    }

    var rank: Int {
        switch self {
        case .safe: 0
        case .info: 1
        case .warning: 2
        case .critical: 3
        }
    }

    var color: Color {
        switch self {
        case .safe: DoctorPalette.healthy
        case .info: DoctorPalette.cobalt
        case .warning: DoctorPalette.amber
        case .critical: DoctorPalette.crimson
        }
    }

    var label: String {
        switch self {
        case .safe: "Sain"
        case .info: "Info"
        case .warning: "Attention"
        case .critical: "Critique"
        }
    }
}

enum DoctorPalette {
    static let cobalt = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(red: 0.36, green: 0.55, blue: 0.96, alpha: 1.0)
            : NSColor(red: 0.17, green: 0.36, blue: 0.90, alpha: 1.0)
    })

    static let healthy = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(red: 0.20, green: 0.78, blue: 0.51, alpha: 1.0)
            : NSColor(red: 0.12, green: 0.54, blue: 0.36, alpha: 1.0)
    })

    static let amber = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(red: 0.94, green: 0.65, blue: 0.20, alpha: 1.0)
            : NSColor(red: 0.78, green: 0.48, blue: 0.08, alpha: 1.0)
    })

    static let crimson = Color(nsColor: NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(red: 0.95, green: 0.36, blue: 0.36, alpha: 1.0)
            : NSColor(red: 0.82, green: 0.20, blue: 0.22, alpha: 1.0)
    })
}

struct StatusDot: View {
    let severity: Severity
    var size: CGFloat = 7

    var body: some View {
        Circle()
            .fill(severity.color)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct StatusDotText: View {
    let text: String
    let severity: Severity
    var font: Font = .callout

    var body: some View {
        HStack(spacing: 6) {
            StatusDot(severity: severity)
            Text(text)
                .font(font)
                .foregroundStyle(.primary)
        }
    }
}

struct SectionHeaderView: View {
    let title: String
    var subtitle: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.title3.weight(.semibold))
                .foregroundStyle(.primary)
            if let subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

struct MetricRow: View {
    let label: String
    let value: String
    var detail: String? = nil
    var severity: Severity? = nil

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            if let severity {
                StatusDot(severity: severity)
            }
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: 16)
            VStack(alignment: .trailing, spacing: 1) {
                Text(value)
                    .font(.body.monospacedDigit().weight(.medium))
                    .foregroundStyle(.primary)
                if let detail, !detail.isEmpty {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 3)
    }
}

struct InlineMeterBar: View {
    let fraction: Double
    var tint: Color = DoctorPalette.cobalt
    var height: CGFloat = 5

    var body: some View {
        GeometryReader { geo in
            let clamped = max(0, min(1, fraction))
            ZStack(alignment: .leading) {
                RoundedRectangle(cornerRadius: height / 2)
                    .fill(Color.primary.opacity(0.09))
                RoundedRectangle(cornerRadius: height / 2)
                    .fill(tint)
                    .frame(width: max(clamped > 0 ? height : 0, geo.size.width * clamped))
                    .animation(.easeOut(duration: 0.25), value: clamped)
            }
        }
        .frame(height: height)
    }
}
