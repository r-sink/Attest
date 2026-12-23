// Local Administrators membership check against an approved baseline list.
let
    BundlePath = pBundlePath,
    // Exact full PrincipalName (DOMAIN\Account) or exact SID (S-1-...) entries.
    ApprovedPrincipals = {
        "CORP\Workstation-Admins"
    },
    AllowLocalBuiltInRid500 = true,
    AllowDomainAdminsRid512 = true,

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
                hostName = if r[HostName] = null then "" else r[HostName],
                pName = if r[PrincipalName] = null then "" else r[PrincipalName],
                pSid = if r[PrincipalSid] = null then "" else r[PrincipalSid],
                memberClass = if r[MemberClass] = null then "" else r[MemberClass],
                isLocalPrincipal = hostName <> "" and Text.StartsWith(pName, hostName & "\", Comparer.OrdinalIgnoreCase),
                isLocalBuiltIn500 = AllowLocalBuiltInRid500 and isLocalPrincipal and Text.EndsWith(pSid, "-500"),
                isDomainAdmins512 = AllowDomainAdminsRid512 and (not isLocalPrincipal) and Text.EndsWith(pSid, "-512") and Comparer.OrdinalIgnoreCase(memberClass, "User") <> 0,
                isExactBaseline = List.AnyTrue(
                    List.Transform(
                        ApprovedPrincipals,
                        (a) => Comparer.OrdinalIgnoreCase(pName, a) = 0 or Comparer.OrdinalIgnoreCase(pSid, a) = 0
                    )
                ),
                status =
                    if r[IsOrphanedSid] = true then "EXCEPTION_ORPHANED_SID"
                    else if isLocalBuiltIn500 or isDomainAdmins512 or isExactBaseline then "BASELINE_APPROVED"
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
