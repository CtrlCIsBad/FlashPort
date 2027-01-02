import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Presents Apple's standard `UIDocumentPickerViewController` configured for selecting
/// an external folder in place without copying into the application sandbox.
struct FolderPicker: UIViewControllerRepresentable {
    let requestID: UUID
    let onSelect: (URL, UUID) -> Void
    let onCancel: (UUID) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder])
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        picker.shouldShowFileExtensions = true
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(requestID: requestID, onSelect: onSelect, onCancel: onCancel)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let requestID: UUID
        private let onSelect: (URL, UUID) -> Void
        private let onCancel: (UUID) -> Void

        init(requestID: UUID, onSelect: @escaping (URL, UUID) -> Void,
             onCancel: @escaping (UUID) -> Void) {
            self.requestID = requestID
            self.onSelect = onSelect
            self.onCancel = onCancel
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else {
                onCancel(requestID)
                return
            }
            onSelect(url, requestID)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onCancel(requestID)
        }
    }
}
