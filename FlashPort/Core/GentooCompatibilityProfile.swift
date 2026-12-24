import Foundation

enum GentooCompatibilityProfile {
    private struct Token {
        let value: String
        let raw: String
    }

    static func evaluate(genericPlan: CompatibilityPlan, osIdentification: OSIdentificationResult?,
                         bootConfiguration: BootConfigurationAnalysis?, destination: DestinationVolumeMetadata,
                         cancellation: InspectionCancellationToken = InspectionCancellationToken()) -> GentooCompatibilityPlan {
        if cancellation.isCancelled || genericPlan.outcome == .cancelled {
            return .init(outcome: .cancelled, proposals: [], findings: genericPlan.findings,
                         requiredActions: [], isComplete: false, successfulBootGuaranteed: false)
        }
        if genericPlan.outcome == .invalidImage || genericPlan.outcome == .unsupported {
            return .init(outcome: .requiredAction, proposals: [], findings: genericPlan.findings,
                         requiredActions: genericPlan.requiredActions, isComplete: false, successfulBootGuaranteed: false)
        }
        if let osIdentification, !osIdentification.conflictingEvidence.isEmpty {
            return .init(outcome: .requiredAction, proposals: [], findings: genericPlan.findings,
                         requiredActions: genericPlan.requiredActions, isComplete: false, successfulBootGuaranteed: false)
        }
        let dependencies = bootConfiguration?.dependencies ?? []
        if let identified = osIdentification?.distribution,
           identified != .unknown && identified != .gentoo {
            return .init(outcome: .noGentooProfile, proposals: [], findings: genericPlan.findings,
                         requiredActions: genericPlan.requiredActions, isComplete: genericPlan.isComplete, successfulBootGuaranteed: false)
        }
        guard let os = osIdentification, isCorroboratedGentoo(os) else {
            return .init(outcome: .noGentooProfile, proposals: [], findings: genericPlan.findings,
                         requiredActions: genericPlan.requiredActions, isComplete: genericPlan.isComplete, successfulBootGuaranteed: false)
        }

        var findings = genericPlan.findings
        var actions = genericPlan.requiredActions
        var proposals: [GentooCorrectionProposal] = []
        let isComplete = genericPlan.isComplete && os.isComplete
        var relevant: [(BootConfigurationDependency, GentooLabelDependencyKind)] = []

        guard let bootConfiguration, bootConfiguration.isComplete,
              bootConfiguration.issues.isEmpty, bootConfiguration.limitsExceeded.isEmpty,
              dependencies.allSatisfy({ $0.resolution == .literal }) else {
            findings.append(.init(id: "gentoo-boot-analysis-incomplete", kind: .bootDependency,
                disposition: .requiredAction,
                message: "Gentoo-specific corrections are withheld because boot configuration analysis is incomplete or ambiguous.",
                path: nil, expression: nil))
            let incompleteAction = CompatibilityRequiredAction(id: "gentoo-boot-analysis-incomplete",
                kind: .investigateIncompleteEvidence,
                description: "Complete and disambiguate boot configuration analysis before proposing Gentoo label corrections.",
                path: nil, expression: nil)
            return .init(outcome: .requiredAction, proposals: [], findings: findings,
                         requiredActions: genericPlan.requiredActions + [incompleteAction], isComplete: false,
                         successfulBootGuaranteed: false)
        }

        for (index, dependency) in dependencies.enumerated() {
            if index % 256 == 0 && cancellation.isCancelled {
                return .init(outcome: .cancelled, proposals: [], findings: findings, requiredActions: actions,
                             isComplete: false, successfulBootGuaranteed: false)
            }
            if dependency.type == .filesystemLabel && isGrubSearch(dependency) {
                relevant.append((dependency, .grubSearchLabel))
            } else if dependency.type == .liveMediaLabel && isGentooLiveCD(dependency) {
                relevant.append((dependency, .kernelLiveCDLabel))
            }
        }

        guard !relevant.isEmpty else {
            findings.append(.init(id: "gentoo-label-dependencies-absent", kind: .bootDependency,
                disposition: .warning, message: "Gentoo identification is present, but no recognized GRUB search-label or kernel CDLABEL expression was analyzed.",
                path: nil, expression: nil))
            return .init(outcome: .unverified, proposals: [], findings: findings, requiredActions: actions,
                         isComplete: false, successfulBootGuaranteed: false)
        }

        let literals = relevant.compactMap { pair -> String? in
            guard pair.0.resolution == .literal else { return nil }
            return pair.0.literalValue
        }
        let distinctLabels = Set(literals)
        if relevant.contains(where: {
            guard $0.0.resolution == .literal, let value = $0.0.literalValue else { return true }
            return value.isEmpty
        }) || distinctLabels.count > 1 {
            let message = distinctLabels.count > 1
                ? "Recognized Gentoo boot entries require conflicting source labels; automatic correction is unsafe."
                : "A Gentoo label expression is dynamic, ambiguous, unsupported, or missing a literal value."
            findings.append(.init(id: "gentoo-label-unresolved", kind: .bootDependency, disposition: .requiredAction,
                message: message, path: relevant.first?.0.sourcePath, expression: relevant.first?.0.originalExpression))
            actions.append(.init(id: "gentoo-label-unresolved", kind: .resolveBootDependency,
                description: "Resolve the Gentoo label expressions and their intended target before proposing edits.",
                path: relevant.first?.0.sourcePath, expression: relevant.first?.0.originalExpression))
            return .init(outcome: .requiredAction, proposals: [], findings: findings, requiredActions: actions,
                         isComplete: false, successfulBootGuaranteed: false)
        }

        let destinationLabel: String
        let labelProvenance: GentooDestinationLabelProvenance
        if let verified = destination.verifiedBootVisibleLabel {
            destinationLabel = verified
            labelProvenance = .independentlyVerified
        } else if let userConfirmed = destination.userConfirmedBootVisibleLabel {
            destinationLabel = userConfirmed
            labelProvenance = .userConfirmed
            findings.append(.init(id: "gentoo-user-confirmed-label", kind: .bootDependency,
                disposition: .requiredAction,
                message: "Conditional proposals use the user-confirmed destination label \(userConfirmed); the label is not independently verified.",
                path: nil, expression: nil))
            if !actions.contains(where: { $0.kind == .verifyDestinationLabel }) {
                actions.append(.init(id: "gentoo-verify-label", kind: .verifyDestinationLabel,
                    description: "Independently verify the destination boot-visible filesystem label before relying on these conditional proposals.",
                    path: nil, expression: nil))
            }
        } else {
            findings.append(.init(id: "gentoo-destination-label-unverified", kind: .bootDependency,
                disposition: .requiredAction,
                message: "The destination's boot-visible label is unavailable. Reported volume names are not used as a substitute.",
                path: nil, expression: nil))
            actions.append(.init(id: "gentoo-verify-label", kind: .verifyDestinationLabel,
                description: "Independently verify the destination's boot-visible filesystem label or explicitly provide a user-confirmed label for conditional proposals.",
                path: nil, expression: nil))
            return .init(outcome: .requiredAction, proposals: [], findings: findings, requiredActions: actions,
                         isComplete: false, successfulBootGuaranteed: false)
        }
        guard validProposedLabel(destinationLabel) else {
            findings.append(.init(id: "gentoo-destination-label-unsafe", kind: .destinationFilesystem,
                disposition: .requiredAction,
                message: "The destination label contains characters unsupported for a safe targeted Gentoo token correction.",
                path: nil, expression: nil))
            let unsafeAction = CompatibilityRequiredAction(id: "gentoo-destination-label-unsafe",
                kind: .verifyDestinationLabel,
                description: "Choose a label containing only ASCII letters, digits, underscores, or hyphens, then verify it independently if it is to be relied on.",
                path: nil, expression: nil)
            return .init(outcome: .requiredAction, proposals: [], findings: findings,
                         requiredActions: genericPlan.requiredActions + [unsafeAction], isComplete: false,
                         successfulBootGuaranteed: false)
        }
        if (destination.filesystemKind == .fat32 || destination.filesystemKind == .fat) && (destinationLabel.utf8.count > 11 || !validFATLabel(destinationLabel)) {
            findings.append(.init(id: "gentoo-fat32-label-invalid", kind: .destinationFilesystem,
                disposition: .requiredAction,
                message: "The destination label cannot be represented as a FAT 11-byte volume label.",
                path: nil, expression: nil))
            actions.append(.init(id: "gentoo-fat32-label-invalid", kind: .verifyDestinationLabel,
                description: "Choose a FAT-compatible label of at most 11 bytes and independently verify it before relying on a proposal.", path: nil, expression: nil))
            return .init(outcome: .requiredAction, proposals: [], findings: findings, requiredActions: actions,
                         isComplete: false, successfulBootGuaranteed: false)
        }

        let sourceLabel = literals[0]
        if sourceLabel == destinationLabel {
            findings.append(.init(id: "gentoo-labels-match", kind: .bootDependency, disposition: .information,
                message: labelProvenance == .independentlyVerified
                    ? "Recognized Gentoo label dependencies match the independently verified destination label."
                    : "Recognized Gentoo label dependencies match the user-confirmed label; independent verification is still required.",
                path: nil, expression: nil))
            let complete = isComplete && actions.isEmpty
            return .init(outcome: .matchingLabels, proposals: [], findings: findings,
                         requiredActions: actions, isComplete: complete, successfulBootGuaranteed: false)
        }

        var proposalFailure = false
        for (dependency, kind) in relevant {
            if cancellation.isCancelled {
                return .init(outcome: .cancelled, proposals: [], findings: findings, requiredActions: actions,
                             isComplete: false, successfulBootGuaranteed: false)
            }
            guard let oldLabel = dependency.literalValue,
                  let token = targetToken(in: dependency.originalExpression, oldLabel: oldLabel, kind: kind),
                  let replacement = proposedToken(token, newLabel: destinationLabel, kind: kind) else {
                proposalFailure = true
                findings.append(.init(id: "gentoo-target-unrecognized-\(dependency.sourcePath)-\(dependency.lineNumber)",
                    kind: .bootDependency, disposition: .requiredAction,
                    message: "The exact recognized Gentoo label token could not be isolated safely; no correction is proposed.",
                    path: dependency.sourcePath, expression: dependency.originalExpression))
                actions.append(.init(id: "gentoo-target-unrecognized-\(dependency.sourcePath)-\(dependency.lineNumber)",
                    kind: .resolveBootDependency, description: "Review this label expression manually; unrelated configuration text must be preserved.",
                    path: dependency.sourcePath, expression: dependency.originalExpression))
                continue
            }
            proposals.append(.init(id: "\(dependency.sourcePath):\(dependency.lineNumber):\(kind.rawValue)",
                path: dependency.sourcePath, lineNumber: dependency.lineNumber, dependencyKind: kind,
                currentLabel: oldLabel, targetDestinationLabel: destinationLabel,
                destinationLabelProvenance: labelProvenance,
                recognizedExpression: token.raw, proposedExpression: replacement))
        }
        if proposalFailure || proposals.count != relevant.count {
            return .init(outcome: .requiredAction, proposals: [], findings: findings, requiredActions: actions,
                         isComplete: false, successfulBootGuaranteed: false)
        }
        findings.append(.init(id: "gentoo-label-mismatch", kind: .bootDependency, disposition: .requiredAction,
            message: labelProvenance == .independentlyVerified
                ? "Gentoo boot entries use \(sourceLabel), but the verified destination label is \(destinationLabel). Targeted proposals are available; no source file is changed."
                : "Gentoo boot entries use \(sourceLabel), while the user-confirmed destination label is \(destinationLabel). Conditional proposals are available pending independent verification; no source file is changed.",
            path: proposals.first?.path, expression: proposals.first?.recognizedExpression))
        actions.append(.init(id: "gentoo-label-mismatch", kind: .updateRecognizedBootDependency,
            description: "Review the targeted GRUB and kernel label token proposals while preserving all surrounding configuration content.",
            path: proposals.first?.path, expression: proposals.first?.recognizedExpression))
        let correctedIDs = Set(relevant.map { pair in
            "dependency-\(pair.0.sourcePath)-\(pair.0.lineNumber)-\(pair.0.type.rawValue)-\(pair.0.literalValue ?? String(describing: pair.0.resolution))"
        })
        let unrelatedActions = actions.filter {
            !($0.kind == .resolveBootDependency && correctedIDs.contains($0.id))
        }
        return .init(outcome: .correctionProposalsAvailable, proposals: proposals, findings: findings,
                     requiredActions: unrelatedActions,
                     isComplete: isComplete && labelProvenance == .independentlyVerified,
                     successfulBootGuaranteed: false)
    }

    private static func isGrubSearch(_ dependency: BootConfigurationDependency) -> Bool {
        var path = dependency.sourcePath.lowercased()
        while path.hasPrefix("/") { path.removeFirst() }
        guard path == "grub.cfg" || path == "efi/boot/grub.cfg" || path.hasSuffix("/grub/grub.cfg") else { return false }
        let command = dependency.originalExpression.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return command.hasPrefix("search ") || command == "search" || command.hasPrefix("search.fs_label ")
    }

    private static func isGentooLiveCD(_ dependency: BootConfigurationDependency) -> Bool {
        dependency.originalExpression.localizedCaseInsensitiveContains("root=live:CDLABEL=")
    }

    private static func targetToken(in expression: String, oldLabel: String, kind: GentooLabelDependencyKind) -> Token? {
        guard let tokens = tokenize(expression), !tokens.isEmpty else { return nil }
        if kind == .kernelLiveCDLabel {
            let matches = tokens.filter { token in
                guard let range = token.value.range(of: "root=live:CDLABEL=", options: [.caseInsensitive]) else { return false }
                return String(token.value[range.upperBound...]) == oldLabel
            }
            guard matches.count == 1, let match = matches.first else { return nil }
            guard match.value.range(of: "root=live:CDLABEL=", options: [.caseInsensitive]) != nil else { return nil }
            return match
        }

        let command = tokens[0].value.lowercased()
        var candidates: [Token] = []
        if command == "search.fs_label" {
            candidates = tokens.dropFirst().filter { $0.value == oldLabel }
        } else {
            var index = 1
            while index < tokens.count {
                let value = tokens[index].value
                if value == "-l" || value == "--label" {
                    guard index + 1 < tokens.count else { return nil }
                    if tokens[index + 1].value == oldLabel { candidates.append(tokens[index + 1]) }
                    index += 2
                    continue
                }
                if value.hasPrefix("--label=") || value.hasPrefix("-l=") {
                    if let separator = value.firstIndex(of: "="), String(value[value.index(after: separator)...]) == oldLabel {
                        candidates.append(tokens[index])
                    }
                }
                index += 1
            }
        }
        guard candidates.count == 1 else { return nil }
        return candidates.first
    }

    private static func proposedToken(_ token: Token, newLabel: String, kind: GentooLabelDependencyKind) -> String? {
        guard validProposedLabel(newLabel) else { return nil }
        if kind == .kernelLiveCDLabel {
            guard let targetRange = token.value.range(of: "root=live:CDLABEL=", options: [.caseInsensitive]) else { return nil }
            let updated = String(token.value[..<targetRange.upperBound]) + newLabel
            if token.raw.hasPrefix("\"") && token.raw.hasSuffix("\"") { return "\"" + updated + "\"" }
            if token.raw.hasPrefix("'") && token.raw.hasSuffix("'") { return "'" + updated + "'" }
            return updated
        }
        if token.raw.contains("=") {
            guard let separator = token.raw.firstIndex(of: "=") else { return nil }
            let prefix = String(token.raw[...separator])
            let valueRaw = String(token.raw[token.raw.index(after: separator)...])
            if valueRaw.hasPrefix("\"") && valueRaw.hasSuffix("\"") { return prefix + "\"" + newLabel + "\"" }
            if valueRaw.hasPrefix("'") && valueRaw.hasSuffix("'") { return prefix + "'" + newLabel + "'" }
            return prefix + newLabel
        }
        if token.raw.hasPrefix("\"") && token.raw.hasSuffix("\"") { return "\"" + newLabel + "\"" }
        if token.raw.hasPrefix("'") && token.raw.hasSuffix("'") { return "'" + newLabel + "'" }
        return newLabel
    }

    private static func validFATLabel(_ label: String) -> Bool {
        validProposedLabel(label)
    }

    private static func validProposedLabel(_ label: String) -> Bool {
        !label.isEmpty && label.utf8.allSatisfy {
            ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 95 || $0 == 45
        }
    }

    private static func isCorroboratedGentoo(_ result: OSIdentificationResult) -> Bool {
        guard result.distribution == .gentoo, result.family == .linux, result.isComplete,
              result.confidence != .low, result.conflictingEvidence.isEmpty else { return false }
        return Set(result.supportingEvidence.map { $0.source.lowercased() }).count >= 2
    }

    private static func tokenize(_ text: String) -> [Token]? {
        let chars = Array(text)
        var tokens: [Token] = []
        var index = 0
        while index < chars.count {
            while index < chars.count && chars[index].isWhitespace { index += 1 }
            if index >= chars.count || chars[index] == "#" { break }
            let start = index
            var value = ""
            var quote: Character?
            var escaped = false
            while index < chars.count {
                let c = chars[index]
                if escaped { value.append(c); escaped = false; index += 1; continue }
                if c == "\\" && quote != "'" { escaped = true; index += 1; continue }
                if let active = quote {
                    if c == active { quote = nil } else { value.append(c) }
                    index += 1
                    continue
                }
                if c == "'" || c == "\"" { quote = c; index += 1; continue }
                if c.isWhitespace || c == "#" { break }
                value.append(c)
                index += 1
            }
            guard quote == nil, !escaped else { return nil }
            let end = index
            guard end > start else { return nil }
            tokens.append(Token(value: value, raw: String(chars[start..<end])))
            if index < chars.count && chars[index] == "#" { break }
        }
        return tokens
    }
}
