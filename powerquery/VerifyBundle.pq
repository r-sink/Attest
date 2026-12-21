// Checks bundle completeness in Excel / Power BI against manifest.json and audit-trail.jsonl.
// Pair with Verify.ps1 (-ReportPath) to bring cryptographic SHA-256 results into the workbook.
(
    BundlePath as text,
    optional VerificationReportPath as nullable text
) as table =>
let
    NormalizedRoot = Text.TrimEnd(Text.Replace(BundlePath, "/", "\"), "\") & "\",
    RootLen = Text.Length(NormalizedRoot),

    DiskFilesRaw = Folder.Files(NormalizedRoot),
    DiskFiles = Table.Buffer(
        Table.AddColumn(
            DiskFilesRaw,
            "RelativePath",
            each Text.Replace(Text.Range([Folder Path] & [Name], RootLen), "\", "/"),
            type text
        )
    ),
    DiskByPath = Record.FromList(
        Table.ToRecords(Table.SelectColumns(DiskFiles, {"RelativePath", "Content"})),
        DiskFiles[RelativePath]
    ),

    GetDiskBinary = (relPath as text) as nullable binary =>
        if Record.HasFields(DiskByPath, relPath) then Record.Field(DiskByPath, relPath)[Content] else null,

    ManifestBinary = GetDiskBinary("manifest.json"),
    Manifest = if ManifestBinary <> null then Json.Document(ManifestBinary) else error "manifest.json not found in bundle root.",

    PsReport =
        if VerificationReportPath <> null and Text.Trim(VerificationReportPath) <> ""
        then Json.Document(File.Contents(VerificationReportPath))
        else null,

    PsByPath =
        if PsReport <> null and Record.HasFields(PsReport, "artifacts")
        then Record.FromList(PsReport[artifacts], List.Transform(PsReport[artifacts], each _[Path]))
        else [],

    ArtifactRecords = Manifest[artifacts],
    ArtifactChecks = List.Transform(
        ArtifactRecords,
        (art as record) as record =>
            let
                rel = art[path],
                content = GetDiskBinary(rel),
                actualBytes = if content = null then null else Binary.Length(content),
                psEntry = if Record.HasFields(PsByPath, rel) then Record.Field(PsByPath, rel) else null,
                collectionStatus = Record.FieldOrDefault(art, "status", "COLLECTED"),
                collectionReason = Record.FieldOrDefault(art, "reason", ""),
                integrityStatus =
                    if content = null then "MISSING"
                    else if actualBytes <> art[size_bytes] then "SIZE_MISMATCH"
                    else if psEntry <> null then psEntry[Status]
                    else "SIZE_OK_RUN_PS_VERIFIER",
                notes =
                    if collectionReason <> "" then collectionReason
                    else "Rows: " & Number.ToText(art[row_count], "G", "en-US")
            in
                [
                    Scope = "Artifact",
                    Path = rel,
                    ControlId = art[control_id],
                    CollectionStatus = collectionStatus,
                    ExpectedBytes = art[size_bytes],
                    ActualBytes = actualBytes,
                    ExpectedSha256 = Text.Lower(art[sha256]),
                    IntegrityStatus = integrityStatus,
                    Notes = notes
                ]
    ),

    AuditLogMeta = Manifest[audit_log],
    AuditLogBinary = GetDiskBinary(AuditLogMeta[path]),
    AuditLogBytes = if AuditLogBinary = null then null else Binary.Length(AuditLogBinary),

    LogCheck =
        if AuditLogBinary = null then
            [Status = "MISSING", Notes = "audit-trail.jsonl not found"]
        else
            let
                rawText = Text.FromBinary(AuditLogBinary, TextEncoding.Utf8),
                lines = List.Select(Text.Split(Text.Replace(rawText, "#(cr)#(lf)", "#(lf)"), "#(lf)"), each Text.Length(_) > 0),
                genesis = Text.Repeat("0", 64),
                walk = List.Accumulate(
                    lines,
                    [Seq = 0, PrevHash = genesis, PrevUtc = null, Errors = {}],
                    (acc as record, line as text) as record =>
                        let
                            parsed = try Json.Document(line),
                            nextSeq = acc[Seq] + 1
                        in
                            if parsed[HasError] then
                                [Seq = nextSeq, PrevHash = acc[PrevHash], PrevUtc = acc[PrevUtc], Errors = acc[Errors] & {"Invalid JSON at seq " & Number.ToText(nextSeq)}]
                            else
                                let
                                    rec = parsed[Value],
                                    utcVal = try DateTimeZone.FromText(rec[timestamp_utc], "en-US"),
                                    utcOk = Text.EndsWith(rec[timestamp_utc], "Z") and not utcVal[HasError],
                                    lineErrors = List.RemoveNulls({
                                        if rec[seq] <> nextSeq then "Sequence gap at " & Number.ToText(nextSeq) else null,
                                        if Text.Lower(rec[prev_hash]) <> acc[PrevHash] then "Broken prev_hash link at seq " & Number.ToText(nextSeq) else null,
                                        if not utcOk then "Invalid UTC timestamp at seq " & Number.ToText(nextSeq) else null,
                                        if utcOk and acc[PrevUtc] <> null and utcVal[Value] < acc[PrevUtc] then "UTC clock rollback at seq " & Number.ToText(nextSeq) else null
                                    })
                                in
                                    [
                                        Seq = nextSeq,
                                        PrevHash = Text.Lower(rec[entry_hash]),
                                        PrevUtc = if utcOk then utcVal[Value] else acc[PrevUtc],
                                        Errors = acc[Errors] & lineErrors
                                    ]
                ),
                allErrors = walk[Errors] & List.RemoveNulls({
                    if walk[Seq] <> AuditLogMeta[entry_count] then "Entry count mismatch" else null,
                    if walk[PrevHash] <> Text.Lower(AuditLogMeta[chain_head_hash]) then "Chain head hash mismatch" else null,
                    if AuditLogBytes <> AuditLogMeta[size_bytes] then "File size mismatch" else null
                }),
                psIntact = if PsReport <> null then PsReport[is_intact] else null,
                status =
                    if List.Count(allErrors) > 0 then "CHAIN_STRUCTURE_ERROR"
                    else if psIntact = true then "VERIFIED"
                    else if psIntact = false then "FAILED_PS_VERIFIER"
                    else "STRUCTURE_OK_RUN_PS_VERIFIER",
                notes =
                    if List.Count(allErrors) > 0 then Text.Combine(allErrors, "; ")
                    else Number.ToText(walk[Seq], "G", "en-US") & " entries; head " & Text.Start(walk[PrevHash], 16) & "..."
            in
                [Status = status, Notes = notes],

    AuditLogRow = {[
        Scope = "AuditLog",
        Path = AuditLogMeta[path],
        ControlId = "",
        CollectionStatus = "RECORDED",
        ExpectedBytes = AuditLogMeta[size_bytes],
        ActualBytes = AuditLogBytes,
        ExpectedSha256 = Text.Lower(AuditLogMeta[sha256]),
        IntegrityStatus = LogCheck[Status],
        Notes = LogCheck[Notes]
    ]},

    ExpectedPaths = List.Buffer(
        List.Combine({{"manifest.json", "SHA256SUMS.txt", AuditLogMeta[path]}, List.Transform(ArtifactRecords, each _[path])})
    ),
    UnexpectedPaths = List.Select(
        DiskFiles[RelativePath],
        (p as text) => not List.Contains(ExpectedPaths, p, Comparer.OrdinalIgnoreCase)
    ),
    UnexpectedRows = List.Transform(
        UnexpectedPaths,
        (extraPath as text) as record =>
            [
                Scope = "UnexpectedFile",
                Path = extraPath,
                ControlId = "",
                CollectionStatus = "UNDECLARED",
                ExpectedBytes = null,
                ActualBytes = Binary.Length(GetDiskBinary(extraPath)),
                ExpectedSha256 = null,
                IntegrityStatus = "UNEXPECTED_FILE",
                Notes = "Present in bundle folder but not listed in manifest.json"
            ]
    ),

    AllRows = List.Combine({AuditLogRow, ArtifactChecks, UnexpectedRows}),
    ResultTable = Table.FromRecords(
        AllRows,
        type table [
            Scope = text,
            Path = text,
            ControlId = text,
            CollectionStatus = text,
            ExpectedBytes = nullable number,
            ActualBytes = nullable number,
            ExpectedSha256 = nullable text,
            IntegrityStatus = text,
            Notes = text
        ]
    )
in
    ResultTable
