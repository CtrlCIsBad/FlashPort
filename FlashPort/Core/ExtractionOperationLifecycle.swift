import Foundation

/// One pending ordinary snapshot is retained and replaced by newer snapshots. The
/// single terminal event is kept separately. Client code always runs on the delivery
/// queue with no service, engine, source, or destination mutex held.
final class ExtractionProgressDelivery: @unchecked Sendable {
    private let lock = NSLock()
    // Each delivery drains serially, while independent operations use a concurrent
    // queue. A client callback may synchronously call back into the service; that
    // nested operation must never wait behind the callback that invoked it.
    private let queue = DispatchQueue(label: "FlashPort.extraction-progress", qos: .utility,
                                      attributes: .concurrent)
    private let drained = DispatchGroup()
    private let callback: (ExtractionProgressSnapshot) -> Void
    private var latest: ExtractionProgressSnapshot?
    private var terminal: ExtractionProgressSnapshot?
    private var terminalSubmitted = false
    private var scheduled = false

    init(callback: @escaping (ExtractionProgressSnapshot) -> Void) { self.callback = callback }

    func submit(_ snapshot: ExtractionProgressSnapshot) {
        lock.lock()
        if terminalSubmitted { lock.unlock(); return }
        if snapshot.stage.isTerminal {
            terminalSubmitted = true
            latest = nil
            terminal = snapshot
        } else {
            latest = snapshot
        }
        let shouldSchedule = !scheduled
        if shouldSchedule {
            scheduled = true
            drained.enter()
        }
        lock.unlock()
        if shouldSchedule { queue.async { self.drain() } }
    }

    func finishAndWait() { drained.wait() }

    private func drain() {
        while true {
            lock.lock()
            let next = terminal ?? latest
            if terminal != nil { terminal = nil }
            else if latest != nil { latest = nil }
            guard let next else {
                scheduled = false
                lock.unlock()
                drained.leave()
                return
            }
            lock.unlock()
            callback(next)
        }
    }
}

/// Operation-wide admission control shared by an extraction service and its future
/// ViewModel adapter. The lease remains held through the caller's cleanup and resource
/// invalidation, so a new operation cannot start while cancellation is still unwinding.
final class ExtractionOperationLifecycle: @unchecked Sendable {
    struct Lease: Hashable, Sendable {
        fileprivate let id: UUID
        fileprivate let operationID: UUID?
    }

    private let lock = NSLock()
    private var activeLease: Lease?
    private var activeCancellation: InspectionCancellationToken?

    final class Authorization: @unchecked Sendable {
        fileprivate let lifecycle: ExtractionOperationLifecycle
        fileprivate let leaseID: UUID
        let operationID: UUID
        let sourceSessionID: UUID
        let sourceValidationID: UUID
        let destinationSessionID: UUID
        fileprivate init(lifecycle: ExtractionOperationLifecycle, leaseID: UUID, operationID: UUID,
                         sourceSessionID: UUID, sourceValidationID: UUID, destinationSessionID: UUID) {
            self.lifecycle = lifecycle
            self.leaseID = leaseID
            self.operationID = operationID
            self.sourceSessionID = sourceSessionID
            self.sourceValidationID = sourceValidationID
            self.destinationSessionID = destinationSessionID
        }

        func matches(_ report: ExtractionPreflightReport, inventory: ExtractionReadyInventory,
                     destination: ExtractionDestinationSession) -> Bool {
            guard lifecycle.authorizationIsCurrent(leaseID: leaseID) else { return false }
            return report.isAuthenticallyIssued
                && report.isWriteReady
                && report.operationID == operationID
                && report.sourceSessionID == sourceSessionID
                && report.sourceValidationID == sourceValidationID
                && report.destinationSessionID == destinationSessionID
                && inventory.sessionID == sourceSessionID
                && inventory.validationID == sourceValidationID
                && destination.sessionID == destinationSessionID
        }
    }

    enum AdmissionError: Error, Equatable { case operationAlreadyActive }

    func begin(operationID: UUID? = nil,
               cancellation: InspectionCancellationToken = InspectionCancellationToken()) throws -> Lease {
        lock.lock()
        defer { lock.unlock() }
        guard activeLease == nil else { throw AdmissionError.operationAlreadyActive }
        let lease = Lease(id: UUID(), operationID: operationID)
        activeLease = lease
        activeCancellation = cancellation
        return lease
    }

    func authorize(_ lease: Lease, preflight report: ExtractionPreflightReport) -> Authorization? {
        lock.lock()
        defer { lock.unlock() }
        guard activeLease == lease, lease.operationID != nil,
              lease.operationID == report.operationID, report.isAuthenticallyIssued, report.isWriteReady,
              let operationID = report.operationID, let sourceSessionID = report.sourceSessionID,
              let sourceValidationID = report.sourceValidationID,
              let destinationSessionID = report.destinationSessionID else { return nil }
        return Authorization(lifecycle: self, leaseID: lease.id, operationID: operationID,
            sourceSessionID: sourceSessionID, sourceValidationID: sourceValidationID,
            destinationSessionID: destinationSessionID)
    }

    private func authorizationIsCurrent(leaseID: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeLease?.id == leaseID
    }

    /// Signals cancellation without releasing admission. Callers release only after
    /// workers have stopped and rollback/resource cleanup has completed.
    func cancel(_ lease: Lease) {
        lock.lock()
        let token = activeLease == lease ? activeCancellation : nil
        lock.unlock()
        token?.cancel()
    }

    func cancelActive() {
        lock.lock()
        let token = activeCancellation
        lock.unlock()
        token?.cancel()
    }

    func finish(_ lease: Lease) {
        lock.lock()
        defer { lock.unlock() }
        guard activeLease == lease else { return }
        activeLease = nil
        activeCancellation = nil
    }

    var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return activeLease != nil
    }
}
