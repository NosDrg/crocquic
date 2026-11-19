# Windows installer 11.6.5-quic.3 — 12/11/2026

Bộ cài MSI x64 cho user hiện tại, tự thêm PATH. Kiểm tra database/payload PASS:
summary x64/compressed/limited privileges; PATH =-PATH và [~];[INSTALLDIR];
HKCU key paths; không có custom action; gỡ mục PATH khi uninstall;
upgrade trong transaction; giải nén 5 payload và so SHA-256 với source.

Windows executable SHA-256: `02e913a621140be2a3d3708200489a12b6505bb95b6455128596942030490f1d`.
MSI hash và hash từng payload có trong file .validation.json cạnh MSI.
Payload gồm executable, START_HERE_VI.md, LICENSE, THIRD_PARTY_NOTICES.md và
THIRD_PARTY_LICENSES.txt. Chưa kiểm tra cài/gỡ native Windows trong môi trường Linux;
bộ cài chưa ký Authenticode. Không ghi native installation là PASS.
