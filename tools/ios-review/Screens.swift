import XCTest

final class VigilStoreScreens: XCTestCase {
    @MainActor
    func testReviewFlow() {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()

        func capture(_ name: String, showing item: XCUIElement) {
            XCTAssertTrue(item.waitForExistence(timeout: 12))
            XCTAssertEqual(app.state, .runningForeground)
            XCTAssertFalse(app.keyboards.firstMatch.exists)
            let image = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            image.name = name
            image.lifetime = .keepAlways
            add(image)
        }

        let editor = app.textViews.firstMatch
        capture("01-check", showing: editor)
        editor.tap()
        editor.typeText("https://consumer.ftc.gov/scams")
        let done = app.buttons["Done"].firstMatch
        if done.waitForExistence(timeout: 2) && done.isHittable { done.tap() }
        let findings = app.buttons["View findings"].firstMatch
        XCTAssertTrue(findings.waitForExistence(timeout: 12))
        findings.tap()
        capture("02-findings", showing: app.staticTexts["Domains in this message"].firstMatch)
        app.tabBars.buttons["Next steps"].firstMatch.tap()
        capture("03-next-steps", showing: app.staticTexts["What happened?"].firstMatch)
        app.tabBars.buttons["Privacy"].firstMatch.tap()
        capture("04-privacy", showing: app.staticTexts["You choose what to share"].firstMatch)
    }
}
