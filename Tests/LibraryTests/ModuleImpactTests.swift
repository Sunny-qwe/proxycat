import Foundation
import Testing
@testable import Library

@MainActor
struct ModuleImpactTests {
    private let store = ModuleStore(file: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))

    @Test func nativePreviewExpandsArgumentsAndSeparatesPermissions() throws {
        var draft = SurgeModule()
        draft.source = """
        #!name=Preview
        #!desc=Local fixture
        #!arguments=site:old.example.test
        #!arguments=target:REJECT
        [MITM]
        hostname = %APPEND% {{{site}}}:8443
        [Header Rewrite]
        http-response ^https://example header-del X-Test
        [Rule]
        DOMAIN,{{{site}}},{{{target}}}
        """
        draft.values = ["site": "new.example.test"]
        let info = try store.preview(draft)
        #expect(info.name == "Preview")
        #expect(info.description == "Local fixture")
        #expect(info.arguments == ["site": "old.example.test", "target": "REJECT"])
        #expect(info.needsHTTPS)
        #expect(info.hosts == ["new.example.test:8443"])
        #expect(info.headers == ["http-response ^https://example header-del X-Test"])
        #expect(info.rules == ["DOMAIN,new.example.test,REJECT"])
        #expect(!draft.enabled && !draft.allowHTTPS && !draft.allowPolicy)
        draft.enabled = true
        #expect(throws: Error.self) { try store.review([draft], profileID: nil) }
        draft.allowPolicy = true
        #expect(throws: Error.self) { try store.review([draft], profileID: nil) }
        draft.values["undeclared"] = "test"
        #expect(throws: Error.self) { try store.preview(draft) }
    }

    @Test(arguments: [
        "mitm: {enable: true}", "[Rule]", "[MITM]\nhostname = %APPEND%",
        "[Script]\ntask = type=cron, script-path=local.js",
        "[Panel]\nDemo = title=Panel demo, content=Sample",
        "#!system=linux\n[Rule]\nDOMAIN,example.test,DIRECT",
        "[Header Rewrite]\nhttp-request . header-add Host test",
        "[Header Rewrite]\nhttp-request [ header-del X-Test"
    ])
    func rejectsPartialOrInapplicableSources(_ source: String) async {
        var draft = SurgeModule()
        draft.source = source
        #expect(throws: Error.self) { try store.preview(draft) }
        await #expect(throws: Error.self) { try await store.save(draft) }
        #expect(store.modules.isEmpty)
    }

    @Test func supportsMultiFormatModulesAndExtendedMitmDirectives() throws {
        var surge = SurgeModule()
        surge.source = """
        #!name=Extended
        [MITM]
        hostname = api.example.test
        skip-server-cert-verify = true
        [URL Rewrite]
        ^https://api\\.example\\.test/ad - reject-dict
        [Body Rewrite]
        http-response ^https://api\\.example\\.test/feed "ad":true "ad":false
        [Map Local]
        ^https://api\\.example\\.test/ping data-type=json data="{\\"ok\\":true}" status-code=200
        """
        let surgeInfo = try store.preview(surge)
        #expect(surgeInfo.format == "surge")
        #expect(surgeInfo.needsHTTPS)
        #expect(surgeInfo.skipVerifyHosts == ["api.example.test"])
        #expect(surgeInfo.urlRewrites.count == 1)
        #expect(surgeInfo.bodyRewrites.count == 1)
        #expect(surgeInfo.mapLocals.count == 1)

        var loon = SurgeModule()
        loon.source = """
        #!name=LoonDemo
        [Argument]
        host = input, ad.loon.test
        [MITM]
        hostname = {host}
        [Rewrite]
        ^https://{host}/banner reject-img
        """
        let loonInfo = try store.preview(loon)
        #expect(loonInfo.format == "loon")
        #expect(loonInfo.hosts == ["ad.loon.test"])
        #expect(loonInfo.urlRewrites.count == 1)

        var qx = SurgeModule()
        qx.source = """
        hostname = reader.test
        ^https://reader\\.test/old url 307 https://reader.test/new
        host, tracker.reader.test, REJECT
        """
        let qxInfo = try store.preview(qx)
        #expect(qxInfo.format == "quantumult-x")
        #expect(qxInfo.hosts == ["reader.test"])
        #expect(qxInfo.urlRewrites.count == 1)
        #expect(qxInfo.rules == ["DOMAIN,tracker.reader.test,REJECT"])

        var stash = SurgeModule()
        stash.source = """
        name: StashDemo
        http:
          mitm:
            - api.stash.test
          url-rewrite:
            - ^https://api\\.stash\\.test/ad - reject-dict
        rules:
          - DOMAIN,api.stash.test,DIRECT
        """
        let stashInfo = try store.preview(stash)
        #expect(stashInfo.format == "stash")
        #expect(stashInfo.name == "StashDemo")
        #expect(stashInfo.hosts == ["api.stash.test"])
        #expect(stashInfo.urlRewrites.count == 1)
        #expect(stashInfo.rules == ["DOMAIN,api.stash.test,DIRECT"])
    }

    @Test func rulesFollowEffectiveScopeAndTargetValidation() throws {
        let profileID = UUID()
        func rule(_ domain: String, _ target: String, _ id: UUID?) -> SurgeModule {
            var draft = SurgeModule(profileID: id)
            draft.source = "[Rule]\nDOMAIN,\(domain),\(target)"
            draft.enabled = true
            draft.allowPolicy = true
            return draft
        }
        let global = rule("global.test", "DIRECT", nil)
        let scoped = rule("scope.test", "Group", profileID)
        var disabled = rule("disabled.test", "Missing", profileID)
        disabled.enabled = false
        let catalog = [scoped, rule("other.test", "Missing", UUID()), disabled, global]
        let yaml = "rules: ['MATCH,DIRECT']"
        let globals = try store.review(catalog, profileID: nil, yaml: yaml)
        #expect(!globals.needsHTTPS)
        #expect(globals.rules == ["DOMAIN,global.test,DIRECT"])
        #expect(throws: Error.self) { try store.review(catalog, profileID: profileID, yaml: yaml) }
        let valid = yaml + "\nproxy-groups: [{name: Group, type: select, proxies: [DIRECT]}]"
        let result = try store.review(catalog, profileID: profileID, yaml: valid)
        #expect(result.rules == ["DOMAIN,global.test,DIRECT", "DOMAIN,scope.test,Group"])
    }

    @Test func insertReplacementAndRemovalCanBroadenOtherModules() throws {
        let id = UUID()
        func hosts(_ assignment: String, profileID: UUID? = nil) -> SurgeModule {
            var module = SurgeModule(profileID: profileID)
            module.source = "[MITM]\nhostname = " + assignment
            module.enabled = true
            module.allowHTTPS = true
            module.caFingerprint = String(repeating: "a", count: 64)
            return module
        }
        let exclusion = hosts("-private.example.test")
        let wildcard = hosts("%APPEND% *.example.test", profileID: id)
        let insert = hosts("%INSERT% private.example.test", profileID: id)
        let replace = hosts("*.test", profileID: id)
        let catalog = [wildcard, exclusion]
        #expect(try store.review(catalog, profileID: nil).hosts == ["-private.example.test"])
        #expect(try store.review(catalog, profileID: id).hosts == ["-private.example.test", "*.example.test"])
        let inserted = try store.review(catalog + [insert], profileID: id)
        #expect(inserted.hosts == ["private.example.test", "-private.example.test", "*.example.test"])
        #expect(try store.review(catalog + [insert, replace], profileID: id).hosts == ["*.test"])
        #expect(try store.review([wildcard], profileID: id).hosts == ["*.example.test"])
    }
}
