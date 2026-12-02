# Entwurf: Prüfung der Sperrung (Widerruf) von Signierer- und Kettenzertifikat

Stand: 2026-12-02. **Nur Entwurf, nichts gebaut, nichts entschieden.** Alles, was ich nicht gemessen habe, ist
als „ungeprüft“ markiert. Bezug: `docs/grenzen.md` (Punkt „Sperrung“ und „Nicht gelesene Felder“).

## 1. Das Problem

Ein Zeitstempel soll beweisen: „dieser Hash existierte spätestens zur Zeit T“. Der Beweis hängt am Schlüssel des
Zeitstempeldienstes. Wird dieser Schlüssel später kompromittiert und das Zertifikat gesperrt, kann ein Angreifer
Token mit beliebiger, auch zurückdatierter `genTime` fälschen. Von einem echten Token ist ein solches nicht zu
unterscheiden, solange man nicht weiß, **ob und wann** das Zertifikat gesperrt wurde.

- Wurde das Zertifikat erst **nach** T gesperrt und der Schlüssel war bei T noch sicher, bleibt das echte Token
  gültig. Ein Prüfer, der heute nur „gesperrt: ja“ sieht, würde es zu Unrecht verwerfen.
- Wurde der Schlüssel **vor** T kompromittiert, ist die Zeit im Token wertlos. Das lässt sich nur mit Sperrdaten
  erkennen, die zeitnah zu T erhoben wurden (Sperrstatus „gut“ zum Zeitpunkt kurz nach T).
- Die Bibliothek prüft heute nur die Gültigkeit der Zertifikate zu `genTime` (`docs/grenzen.md`). Sie weist darauf
  hin (`signerNotAfter`), mehr nicht. Langzeitwert verlangt Sperrdaten aus der Zeit des Stempelns (LTV).

## 2. Was die vier aufgezeichneten Tokens enthalten (gemessen, OpenSSL 3.0.13)

Geprüft mit `openssl ts -reply -token_out`, dann `openssl asn1parse` auf `tests/fixtures/{certum,digicert,
sectigo,freetsa}.tsr`:

- SignedData-Felder auf oberster Ebene: Version, `digestAlgorithms`, `encapContentInfo`, `[0] certificates`,
  `signerInfos`. **Kein `[1] crls` in keinem der vier Tokens.** Kein OCSP-Eintrag (`id-ri-ocsp-response`,
  `OtherRevocationInfoFormat`) in `crls`. Auch in den signierten Attributen kein `adbe-revocationInfoArchival`.
  (Letzteres nur über die ASN.1-Ausgabe gesucht, nicht Byte für Byte geprüft.)
- In den mitgelieferten Zertifikaten (Signierer, Zwischen-CA, bei DigiCert und Certum auch Wurzel) stehen
  **Verweise**: `CRL Distribution Points` und `Authority Information Access` mit OCSP-URL bei allen vier Diensten
  (alle `http`; FreeTSA OCSP auf Port 2560). Die Daten selbst sind nicht im Token.
- Folge: Die Dienste liefern **keine** Sperrdaten mit. Wer Sperrdaten will, muss sie selbst beschaffen, und zwar
  möglichst bald nach dem Stempeln. Spätere Beschaffung sagt über den Status zum Zeitpunkt T nichts.
- Ungeprüft: ob die Dienste bei anderer Anfrage (z. B. `certReq`-Varianten) Sperrdaten mitgeben; ob OCSP-Responder
  der vier Dienste erreichbar sind und mit `http` aus einem Browser (CORS, Mixed Content) überhaupt nutzbar wären.

## 3. Optionen

**A. In das Token eingebettete Daten lesen** (`crls` mit CRL oder OCSP-Antwort, RFC 5652 / RFC 6960 Anhang). Heute
wird `crls` nur auf das Tag geprüft. Die Daten sind **nicht signiert** (sie liegen außerhalb von `signedAttrs`),
tragen aber eigene Signaturen (CRL von der CA, OCSP vom Responder). Nutzen gleich null, solange die Dienste nichts
einbetten (Abschnitt 2). Nur als Vorbereitung für künftige qualifizierte Dienste sinnvoll.

**B. Sperrdaten als Parameter der Prüfung** (Aufrufer liefert CRL-Bytes oder OCSP-Antwort-Bytes, die Bibliothek
bleibt rein, kein `fetch`, kein `node:`). Die Bibliothek prüft: Signatur der CRL/OCSP-Antwort durch den Aussteller
der Kette, `thisUpdate`/`nextUpdate` bzw. `producedAt`, Seriennummer des Signierers und der Zwischenzertifikate
gelistet oder nicht, Verhältnis zu `genTime`. Das Beschaffen ist Sache des Aufrufers (Relay, App).

**C. Beweisformat v1 erweitern**: Das Relay oder der Client holt unmittelbar nach dem Stempeln OCSP/CRL der Kette
und legt sie im Beweis ab (neues optionales Feld). Spätere Prüfung ist dann offline möglich (LTV). Erfordert Netz
im Relay (neue ausgehende Ziele, derzeit gilt „nur die Adresse aus `services.json`“) oder im Client.

**D. Nur Beschaffen, nie Prüfen** (Daten ablegen, Prüfung dem Aufrufer überlassen): schwächer, unnötig, weil B die
Prüfung ohnehin rein anbietet. Verworfen.

**E. Gar nichts, nur dokumentieren und mehrere Dienste / zeitnahes Neu-Stempeln empfehlen.** Ist der Stand heute.

## 4. Was die Bibliothek offline kann

Alles in B ist reine Rechnung auf Bytes: DER lesen (CRL: `TBSCertList`, OCSP: `BasicOCSPResponse`), Signatur
prüfen (WebCrypto, vorhandener Weg), Zeiten vergleichen (Uhr ist Parameter). Der neue Leser ist von gleicher Art wie
`parseCertificate`: streng, begrenzt, wirft nur `ReaderError`. Kein Nachladen von Zertifikaten über AIA, keine
Netzabfrage, keine Indirekt-CRLs, keine Delta-CRLs (zunächst). Was sie **nicht** kann: Sperrdaten finden,
beschaffen, auf Aktualität des Aufrufers prüfen („gibt es eine neuere CRL?“).

## 5. Regel „reiner Kern, kein Netz“

Option B und der Leser in A passen ohne Ausnahme in `src/lib/` (kein `fetch`, `Buffer`, `node:`). Das Beschaffen
(Option C) gehört nach `relay/` oder `src/client/`, nicht in den Kern. Die Regel bleibt unberührt. Die Entscheidung,
ob das Relay ausgehende Verbindungen zu OCSP-/CRL-Adressen der Zertifikate bekommt, ist eine Sicherheitsfrage
(Offenheit des Relays, SSRF über Adressen aus fremden Zertifikaten): nur feste Adressen aus Daten
(`services.json`-Erweiterung), nie die Adresse aus dem Zertifikat. Ungeprüft: ob das mit „not an open proxy“ im
Wortlaut vereinbar ist.

## 6. Folgen für `verifyTimestampToken` und Reason-Codes

Neue Optionen (alle optional, Standard = heutiges Verhalten, jeder falsche Typ `bad-options`):

- `revocation`: Objekt `{ crls?: Uint8Array[], ocsp?: Uint8Array[] }`, höchstens 16 Einträge, je höchstens
  262144 Bytes (Kopie nach Länge, wie sonst).
- `requireRevocationInfo`: boolean. Aus: fehlende Daten sind kein Fehler. An: fehlen sie für Signierer oder ein
  Kettenglied, `revocation-unknown`.
- `revocationMaxAgeMs`: größter Abstand zwischen `genTime` und `thisUpdate`/`producedAt` der Sperrdaten (Standard
  zu entscheiden; Vorschlag: Daten dürfen nicht **vor** `genTime` liegen, sonst sagen sie über T nichts).

Neue Reasons (Entwurf): `revoked` (Seriennummer gelistet, Sperrzeit <= `genTime` oder Grund `keyCompromise` ohne
verlässliche Zeit), `revocation-unknown`, `revocation-stale`, `bad-revocation` (nicht lesbar, Signatur falsch,
falscher Aussteller). Ergebnis um `revocationChecked` (Liste der geprüften Glieder) erweitern.
`docs/data-model.html` und `tests/docs.test.ts` müssen mit. Offen: Wie zählt eine Sperrung **nach** `genTime`
(Standard: gültig, mit Hinweis im Ergebnis; strenge Variante als Option).

## 7. Beweisformat und Versionierung

Heute `readEvidence` für Version 1 (`docs/client.md`). Zusatzfeld `revocation` (Base64url-Listen von CRL/OCSP plus
Abrufzeit) wäre für Leser von v1 unbekannt. Entscheidung offen: (a) Format v1 bleibt und der Leser lehnt unbekannte
Felder weiter ab, also **Version 2** mit dem neuen Feld und ein Leser, der v1 und v2 liest; oder (b) optionales Feld
in v1 (bricht strenge Leser alter Fassungen, v1 ist aber nicht veröffentlicht, 0.1.0 nicht auf npm). Empfehlung:
(a), weil die Strenge der Leser ein Merkmal ist und kein Format stillschweigend wachsen soll. `serializeEvidence`
erzeugt v2 nur, wenn Sperrdaten da sind, sonst weiter v1.

## 8. Testplan

- Eigene CRL und OCSP-Antworten mit `openssl ca -gencrl` und `openssl ocsp` (Test-CA wie in den bestehenden
  `openssl`-Tests); Vergleich: `openssl ts -verify -crl_check` (und `-CRLfile`) gegen unser Ergebnis, Zeilen in
  `tests/openssl.test.ts` und Tabelle in `docs/grenzen.md`. OCSP: `openssl ocsp -respin ... -CAfile`.
- Fälle: gesperrt vor / nach `genTime`, `keyCompromise` mit und ohne Zeit, `removeFromCRL`, `certificateHold`,
  abgelaufene `nextUpdate`, CRL falscher Aussteller, falsche Signatur, OCSP `unknown`, mehrere Antworten, Zwischen-CA
  gesperrt, Anker (ausgenommen), Müll und überlange Eingaben, fremder Realm, feindliche Proxys (`never throws`).
- Lesertests wie `strict-readers` (jedes Feld, Reihenfolge, Länge); Beweisformat-Rundlauf v1/v2; Chromium-Prüfung
  (`browser-check`) um einen Fall.
- Ungeprüft: ob OpenSSL 3.0 `ts -verify` bei fehlender CRL-Datei mit `-crl_check` die Kette ohne Stapel-CRLs
  sauber ablehnt; vorab messen. Keine echten Sperrdaten der Dienste in Fixtures ohne Prüfung der Bedingungen.

## 9. Risiken

- Schein von Sicherheit: „nicht gesperrt“ nur so aktuell wie die Daten; ohne Aktualitätsprüfung irreführend.
- Mehr Code im DER-Leser (CRL, OCSP) = mehr Angriffsfläche; **kein** Prüfer-Review bisher.
- Dienste legen CRLs/OCSP nur über `http` aus, wo sie überhaupt erreichbar sind; Browser blockieren das (ungeprüft).
- Verfügbarkeit: `requireRevocationInfo` an kann sonst gültige Beweise verwerfen.
- Dienste mit `keyCompromise` ohne Zeit: Beweislage rechtlich, nicht technisch zu entscheiden.
- Format v2 erzeugt Wartung zweier Leser.

## 10. Empfehlung und kleinster erster Schritt

1. **Jetzt nur Dokumentation und Messung:** Befund aus Abschnitt 2 in `docs/grenzen.md` eintragen; messen, ob die
   OCSP-Responder der vier Dienste für ein Relay brauchbar antworten (nur Lesen, Hashes von Testtexten).
2. **Erster Baustein (klein, rein):** `readRevocation` und `checkRevocation` für **OCSP-Antworten** (Option B,
   ohne Relay, ohne Format-Änderung): ein Parameter `revocation.ocsp`, neue Reasons `revoked`, `bad-revocation`,
   `revocation-unknown`, Standard aus. Grund für OCSP vor CRL: eine Antwort ist klein und gilt für eine Seriennummer;
   CRLs der Wurzeln können groß sein. Erst danach CRL, dann Beschaffen im Relay und Format v2.
3. Beschaffen und Ablegen (Option C) erst nach Entscheidung zu Abschnitt 5 und Tobias' OK.

## 11. Offene Fragen an Tobias

1. Ist Langzeitnachweis (LTV) ein Ziel für 0.1.0 oder bleibt es bei „Prüfung zum Zeitpunkt des Stempelns“ plus
   Neu-Stempeln?
2. Darf das Relay zusätzlich OCSP/CRL-Adressen der Dienste abrufen (feste Liste in den Daten)? Oder nur der Client?
3. OCSP zuerst, CRL später: einverstanden? Oder nur CRL, weil sie ohne Antwortsignierer auskommt?
4. Beweisformat: v2 mit Sperrfeld (Empfehlung) oder optionales Feld in v1?
5. Sperrung nach `genTime`: Standard „gültig mit Hinweis“ oder „abgelehnt“?
6. Soll `requireRevocationInfo` je existieren, oder bleibt Sperrprüfung immer eine Zusatzauskunft?
