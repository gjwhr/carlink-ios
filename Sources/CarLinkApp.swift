import SwiftUI

@main
struct CarLinkApp: App {
    @StateObject private var session = CarSession()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(session)
        }
    }
}