// ITGC CM-02 / AC-05: Period-of-Reliance Privileged Access & Account Change Log Review
// Highlights Event ID 1102 (audit log cleared), privileged group additions, and self-elevation attempts.
let
    BundlePath = pBundlePath,
    HighRiskGroupTokens = {
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Backup Operators",
        "DnsAdmins"
    },

    NormalizedRoot = Text.TrimEnd(Text.Replace(BundlePath, "/", "\"), "\") & "\",
    Manifest = Json.Document(File.Contents(NormalizedRoot & "manifest.json")),
    ControlMeta = Record.FieldOrDefault(Manifest[controls], "SECURITY_EVENTS", [status = "UNKNOWN", truncated = false]),

    ParseUtc = (val as nullable text) as nullable datetimezone =>
        if val = null or Text.Trim(val) = "" then null else DateTimeZone.FromText(val, "en-US"),

    RawCsv = Csv.Document(
        File.Contents(NormalizedRoot & "artifacts\security-change-events.csv"),
        [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]
    ),
    Headers = Table.PromoteHeaders(RawCsv, [PromoteAllScalars = true]),
    Typed = Table.TransformColumns(
        Headers,
        {
            {"EventTimeUtc", ParseUtc, type nullable datetimezone},
            {"RecordId", each if _ = null or _ = "" then null else Number.FromText(_, "en-US"), Int64.Type},
            {"EventId", each if _ = null or _ = "" then null else Number.FromText(_, "en-US"), Int64.Type}
        }
    ),

    Classified = Table.AddColumn(
        Typed,
        "AuditClassification",
        (r as record) as record =>
            let
                evtId = r[EventId],
                target = if r[TargetAccount] = null then "" else r[TargetAccount],
                isPrivGroup = List.AnyTrue(List.Transform(HighRiskGroupTokens, (g) => Text.Contains(target, g, Comparer.OrdinalIgnoreCase))),
                isGroupAdd = List.Contains({4728, 4732, 4756}, evtId),
                isSelfChange = r[ActorSid] <> null and r[ActorSid] <> "" and (r[ActorSid] = r[MemberSid] or r[ActorSid] = r[TargetSid]),
                severity =
                    if evtId = 1102 then "CRITICAL_LOG_CLEARED"
                    else if isGroupAdd and isPrivGroup and isSelfChange then "HIGH_SELF_PRIV_ESCALATION"
                    else if isGroupAdd and isPrivGroup then "HIGH_PRIV_GROUP_ADD"
                    else if evtId = 4720 or evtId = 4722 then "MEDIUM_PROVISIONING"
                    else "INFO"
            in
                [
                    CollectionStatus = ControlMeta[status],
                    CoversFullPeriod = Record.FieldOrDefault(ControlMeta, "covers_full_period", false),
                    OldestAvailableEventUtc = Record.FieldOrDefault(ControlMeta, "oldest_available_event_utc", null),
                    PopulationTruncated = Record.FieldOrDefault(ControlMeta, "truncated", false),
                    IsSelfModification = isSelfChange,
                    AuditCategory = severity
                ],
        type [
            CollectionStatus = text,
            CoversFullPeriod = logical,
            OldestAvailableEventUtc = nullable text,
            PopulationTruncated = logical,
            IsSelfModification = logical,
            AuditCategory = text
        ]
    ),

    Expanded = Table.ExpandRecordColumn(
        Classified,
        "AuditClassification",
        {"CollectionStatus", "CoversFullPeriod", "OldestAvailableEventUtc", "PopulationTruncated", "IsSelfModification", "AuditCategory"}
    ),
    Sorted = Table.Sort(Expanded, {{"EventTimeUtc", Order.Descending}, {"RecordId", Order.Descending}})
in
    Sorted
