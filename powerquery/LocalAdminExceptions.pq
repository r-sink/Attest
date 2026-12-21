// ITGC AC-04: Local Administrators Baseline Exception Review
// Evaluates local-administrators.csv against approved RID/principal baselines and flags orphaned SIDs.
let
    BundlePath = pBundlePath,
    // Approved principal patterns (case-insensitive substring match against PrincipalName)
    ApprovedPrincipalNames = {
        "Domain Admins",
        "Workstation-Admins"
    },
    AllowBuiltInRid500 = true,

    NormalizedRoot = Text.TrimEnd(Text.Replace(BundlePath, "/", "\"), "\") & "\",
    Manifest = Json.Document(File.Contents(NormalizedRoot & "manifest.json")),
    AsOfUtc = DateTimeZone.FromText(Manifest[collected_at_utc_end], "en-US"),

    ParseBool = (val as nullable text) as nullable logical =>
        if val = null or Text.Trim(val) = "" then null else Logical.FromText(Text.Lower(Text.Trim(val))),

    RawCsv = Csv.Document(
        File.Contents(NormalizedRoot & "artifacts\local-administrators.csv"),
        [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]
    ),
    Headers = Table.PromoteHeaders(RawCsv, [PromoteAllScalars = true]),
    Typed = Table.TransformColumns(
        Headers,
        {
            {"IsOrphanedSid", ParseBool, type nullable logical},
            {"IsBuiltInAdmin", ParseBool, type nullable logical}
        }
    ),

    Evaluated = Table.AddColumn(
        Typed,
        "Review",
        (r as record) as record =>
            let
                pName = if r[PrincipalName] = null then "" else r[PrincipalName],
                pSid = if r[PrincipalSid] = null then "" else r[PrincipalSid],
                isDomainAdminsRid = Text.EndsWith(pSid, "-512"),
                isNamedBaseline = List.AnyTrue(List.Transform(ApprovedPrincipalNames, (a) => Text.Contains(pName, a, Comparer.OrdinalIgnoreCase))),
                isBuiltInApproved = AllowBuiltInRid500 and r[IsBuiltInAdmin] = true,
                status =
                    if r[IsOrphanedSid] = true then "EXCEPTION_ORPHANED_SID"
                    else if isBuiltInApproved or isDomainAdminsRid or isNamedBaseline then "BASELINE_APPROVED"
                    else "EXCEPTION_NON_BASELINE_ADMIN"
            in
                [
                    AsOfUtc = AsOfUtc,
                    ReviewStatus = status
                ],
        type [AsOfUtc = datetimezone, ReviewStatus = text]
    ),

    Expanded = Table.ExpandRecordColumn(Evaluated, "Review", {"AsOfUtc", "ReviewStatus"}),
    Sorted = Table.Sort(Expanded, {{"ReviewStatus", Order.Descending}, {"HostName", Order.Ascending}, {"PrincipalName", Order.Ascending}})
in
    Sorted
