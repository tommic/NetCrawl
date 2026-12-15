# Changelog

Versionen nach [Semantic Versioning](https://semver.org/lang/de/): `MAJOR.MINOR.PATCH`.
Die aktuelle Nummer steht in [`internal/version/VERSION`](internal/version/VERSION) und wird in Server, Crawler und Weboberfläche angezeigt.

**Bei jeder Änderung:** Eintrag hier oben ergänzen und die Nummer in `internal/version/VERSION` hochzählen –
neue Funktion → MINOR (0.6.0 → 0.7.0), Fehlerbehebung → PATCH (0.6.0 → 0.6.1).
Solange die Version mit 0 beginnt, kann sich die API noch ändern.

Die Versionen bis 0.5.0 wurden nachträglich aus den gemergten Pull Requests zusammengestellt.

## 0.19.0 – 2026-12-15

- Crawler-Updates sichtbar: Hinweis auf der Übersicht, solange ein Crawler eine andere Version als der Server hat
  („aktualisiert sich gerade selbst“ bzw. „Update hat nicht geklappt“ mit Knopf zur Anleitung).
- Unter „Netze & Crawler“ eine Anleitung je Crawler statt Tooltip: Update von Hand anstoßen und Log ansehen,
  `auto_update`, Docker (`docker compose up -d --build`), Neuinstallation für Crawler ohne Updater (vor 0.11).
  Versionsspalte: „wird aktualisiert“, „Update hängt“, „neu installieren“.
- Ereignis „Crawler … läuft seit über 1 Std. noch mit Version …“ (Warnung, auch an Discord), wenn ein Crawler eine
  Stunde nach der ersten Abfrage mit alter Version immer noch so anfragt; nach dem Update „Crawler … ist jetzt auf
  Version …“ (Info). Offline-Crawler werden nicht gewarnt.
- API: `outdated_since`, `self_update`, `server_version` je Crawler. Keine Migration, kein Crawler-Update nötig.

## 0.18.0 – 2026-12-15

- Eigene Kategorie-Regeln: Stift ✎ neben jedem Dienst auf der Seite „Dienste“ ordnet die Software (Name enthält …),
  den Dienst (Protokoll) oder den Port einer Kategorie zu. Eigene Regeln gelten vor den eingebauten (Software vor
  Dienst vor Port), auch im KI-Export.
- Eigene Kategorien (z. B. „Backup“, „Kameras“) direkt im Dialog oder unter Administration → Kategorie-Regeln;
  dort auch alle Regeln mit Löschen. Eine gelöschte Kategorie nimmt ihre Regeln mit.
- Nicht erkannte Ports auf der Seite „Dienste“: offene Ports ohne erkannten Dienst erscheinen mit einer Kategorie nach
  der Portnummer und einem eigenen Chip „Nicht erkannt“. API: `category` je Port.
- Migration 0015 (neue Tabellen `service_categories`, `category_rules`). API: `/api/v1/admin/categories`,
  `/api/v1/admin/category-rules`.

## 0.17.0 – 2026-12-15

- Vermutetes Betriebssystem je Gerät: abgeleitet aus Hostname und erkannten Diensten – SSH-Banner (Ubuntu, Debian
  mit Version, CentOS …), Windows-Dienste (RPC, IIS, RDP, Standardnamen `DESKTOP-…`), Apple/iOS, BSD-Firewalls
  (pfSense, OPNsense) und Geräte-Firmware (FRITZ!OS, Synology DSM, QNAP, UniFi, MikroTik). Keine echte
  OS-Erkennung (die bräuchte Root auf dem Crawler), daher mit Begründung; „?“ = nur ein schwacher Hinweis.
- Inventar: Spalte „System“ (Maus darüber zeigt, woraus) und Filter-Chips je Betriebssystem mit Anzahl;
  Geräteseite: „Betriebssystem“ in den Stammdaten. KI-Export: Zeile „System: …“ je Gerät. API: `os` je Host.
- Kein Crawler-Update und keine Migration nötig; die Vermutung wird beim Anzeigen berechnet.

## 0.16.0 – 2026-12-15

- Weniger Fehlmeldungen bei Ports, die nur manchmal antworten (typisch HTTP/HTTPS auf ausgelasteten Servern):
  Antwortet ein bekannter offener Port im Portscan nicht, prüft der Crawler ihn noch bis zu zweimal mit längerer
  Wartezeit nach (4 × Timeout, 2–10 s). Erst wenn er dann weiter schweigt, meldet NetCrawl „nicht mehr offen“ – mit
  dem Zusatz „(nachgeprüft)“. Bisher reichte ein einziger verpasster Verbindungsversuch für das Paar „nicht mehr
  offen“ / „neu offen“ bei jedem Scan.
- Wartezeit pro Port je Netz einstellbar (Netz bearbeiten → „Wartezeit pro Port“, 100–10.000 ms, Standard 500;
  CLI `--port-timeout`). Migration 0014, bestehende Netze behalten 500 ms.
- Protokoll: Portscan-Jobs tragen `recheck` (bekannte offene Ports je Adresse), Ergebnisse `rechecked`. Ältere
  Crawler ignorieren das Feld und melden wie bisher; für die Nachprüfung muss der Crawler aktualisiert werden.

## 0.15.0 – 2026-11-30

- Eigene Geräteseite statt Seitenpanel: Klick auf ein Gerät im Inventar öffnet `#/geraet/<Netz>/<IP>` (Zurück im
  Browser und Links funktionieren). Oben Kennzahlen für den gewählten Zeitraum: gesehen in %, Ausfälle mit dem
  längsten, offene Ports, Port-Änderungen (davon nicht gemeldet).
- Verlauf als Zeitleiste (24 Std., 7 Tage, 30 Tage): eine Zeile für das Gerät (gesehen / nicht gesehen) und eine je
  Port (offen); Maus über einen Balken zeigt die Zeiten.
- Ports mit Anteil „offen“ im Zeitraum, auch gerade geschlossene; Glocke zum Umschalten des Reportings, Stammdaten,
  Ereignisse des Geräts (ohne den eigenen Namen in jeder Zeile, „Mehr anzeigen“).
- Abwesenheiten werden jetzt gespeichert: verpasst ein Gerät einen Erkennungslauf, wird die Lücke festgehalten –
  auch kurze unter der Offline-Schwelle (90 Tage, Migration 0013). Ältere Lücken kommen aus den Offline-Ereignissen.
- Ereignisliste: das Gerät ist ein Link auf seine Seite. API: `absences` je Host.

## 0.14.0 – 2026-11-30

- Reporting pro Gerät und Port deaktivieren: für Ports, die regelmäßig auf- und zugehen (z. B. SSH für Backups auf
  Switches). Ihre Änderungen stehen weiter in den Ereignissen (Stufe „Info“, Hinweis „Reporting deaktiviert“),
  werden aber nie an Discord gemeldet – unabhängig von der eingestellten Stufe. Andere Ports bleiben gemeldet.
- Glocken-Symbol mit Tooltip zum Umschalten: an der neuesten Port-Meldung je Gerät in den Ereignissen und an jedem
  offenen Port im Host-Panel. Glocke = wird gemeldet, durchgestrichen (grün) = Reporting aus; ältere, nicht gemeldete
  Änderungen tragen ein kleines durchgestrichenes Symbol. Beim Deaktivieren schlägt ein Dialog alle Geräte des Netzes
  vor, auf denen derselbe Port in den letzten 7 Tagen auf- oder zugegangen ist, und setzt sie in einem Schritt.
- Host-Panel: Abschnitt „Ports ohne Reporting“ (auch gerade geschlossene Ports) und Feld für weitere Portnummern.
- Gerätenamen überall: Meldungen (auch in Discord) nennen das Gerät als „IP (Eigener Name, Hostname)“.
  Ereignisliste mit neuer Spalte „Gerät“, die Übersicht zeigt das Gerät unter jeder Meldung.
- API: `POST /api/v1/admin/hosts/quiet-port`, `GET /api/v1/admin/hosts/port-changes`; `quiet_ports` je Host,
  `quiet` je Ereignis (Migration 0012).

## 0.13.0 – 2026-11-27

- Dienste gruppiert: Jeder Dienst gehört zu einer Kategorie (Web, Fernzugriff, Dateifreigabe, Datenbanken, Mail,
  Netzdienste, Medien & Smart Home, Drucker, Sonstiges) – nach Software, Dienstname oder Port.
- Seite „Dienste“: Filter-Chips mit Anzahl; je Kategorie eine Tabelle (Software, Version, Dienst, Gerät, Port, Erkannt).
  Software, die mehrfach läuft, steht in einer Zeile mit Pfeil und klappt ihre Vorkommen auf.
  Schalter „Nach Kategorie | Nach Gerät“. Host-Panel: Ports nach Kategorie sortiert, mit Etikett.
- Export für KI-Agenten: Software-Übersicht nach Kategorien gegliedert. API: `category`, `category_label` je Dienst.

## 0.12.0 – 2026-11-27

- Export für KI-Agenten: das Inventar als Text (`GET /api/v1/export.txt`) – Netze, Geräte mit offenen Ports,
  Diensten und Versionen, Software-Übersicht, Änderungen der letzten 7 Tage (`days`, `network_id` wählbar).
  Ansehen und Herunterladen unter „Administration“.
- Lese-Tokens für Agenten: in der Oberfläche erzeugen (Wert wird einmal angezeigt), auflisten mit letzter Nutzung,
  löschen. Sie erlauben nur den Export, keine Admin-Funktionen (Migration 0011).

## 0.11.0 – 2026-11-27

- Crawler aktualisieren sich selbst: Der Crawler meldet seine Version, der Server antwortet mit seiner
  (`X-NetCrawl-Version`). Weicht sie ab, stößt der Crawler den neuen Updater `netcrawl-agent-update` an (root,
  systemd). Der holt den `netcrawl-agent` selbst vom Server über den gepinnten TLS-Schlüssel, prüft SHA-256 und Version
  gegen `/install/agent/latest`, tauscht ihn aus und startet den Crawler neu. Zusätzlich ein Timer alle 6 Stunden.
  Abschaltbar mit `"auto_update": false` in der `agent.json`.
- Crawler-Liste: Spalte „Version“, veraltete Crawler sind markiert.
- Einmalig: Crawler, die vor 0.11.0 installiert wurden, einmal neu installieren (danach automatisch).
  Das Deinstallations-Skript entfernt auch den Updater.

## 0.10.0 – 2026-11-27

- Dienste und Versionen: Beim Portscan erkennt der Crawler die Software hinter jedem offenen Port –
  mit `nmap -sV`, wenn nmap installiert ist, sonst über Banner, HTTP-Header und TLS (OpenSSH, nginx, Apache,
  Postfix, Exim, MySQL/MariaDB, FTP, Dovecot …). Gespeichert pro Port (Migration 0008).
- Eigener Zeitplan pro Netz: „Diensterkennung alle …“ (Standard 24 Std., mindestens 15 Min.). Der Portscan kann
  öfter laufen; nur der fällige Portscan erkennt auch die Dienste. Neue Geräte und „Portscan jetzt“ immer.
  API: `service_interval_minutes`, Kommandozeile: `--service-interval` (Migration 0009).
- Neue Seite **Dienste**: Software mit allen Versionen und Anzahl Geräte, darunter alle Dienste einzeln, mit Suche.
  Im Host-Panel steht der Dienst neben jedem Port.
- Meldungen: andere Version derselben Software → Info, andere Software auf einem Port → Warnung.
  „Port neu offen“ nennt den erkannten Dienst.
- Das Docker-Image des Crawlers basiert jetzt auf `debian:12-slim` und enthält nmap.
- Crawler: `no_service_detection: true` in der `agent.json` schaltet die Erkennung ab. Protokoll: Job-Feld `services`.
- Handy: Die Seite war breiter als der Bildschirm (Menüleiste drückte die Seite auf); jetzt scrollt nur die Menüleiste.

## 0.9.0 – 2026-11-27

- Netz-Panel überarbeitet: Einstellungen in Gruppen (Netz, Zeitplan, Ports, Meldungen, Optionen),
  jede mit kurzer Erklärung. Host-Erkennung und Portscan stehen untereinander mit eigener Einheit (Min./Std.),
  Offline-Schwellen wahlweise in Stunden oder Tagen. „Ausnehmen“ erklärt die Schreibweise.
- Ports beim Portscan: Die Auswahl zeigt, wie viele Ports sie umfasst; die Liste steht im Tooltip bzw. zum Aufklappen.
  Neu „Eigene Ports …“ mit Einzelports und Bereichen (`22, 80, 8000-8100`); `scan_ports` in der API und `--scan-ports`
  auf der Kommandozeile verstehen jetzt auch Bereiche. API: `GET /api/v1/admin/network-options` (Port-Auswahlen und Standardwerte).
- Ungespeicherte Änderungen gehen nicht mehr verloren: Klick daneben, Esc oder „Schließen“ fragen nach
  („Verwerfen“ / „Weiter bearbeiten“). Speichern und Abbrechen bleiben unten immer sichtbar.
- Neue Netze werden im selben Panel angelegt („Netz anlegen“) statt im Formular unten auf der Seite.
- „Wichtig“ neu gedacht: Wichtige Geräte haben eine eigene, kurze Schwelle –
  „Kritisch“ nach 60 Minuten Fehlen (pro Netz einstellbar, mindestens 5 Minuten) statt erst nach der Warnschwelle (7 Tage).
  Im Host-Panel per Schalter mit Erklärung setzbar. API: `offline_critical_minutes`, Kommandozeile: `--offline-critical`.
  Die Schwelle muss länger sein als die Host-Erkennung (ein einzelner verpasster Rundgang löst keinen Alarm aus);
  ohne Angabe gilt 60 Minuten, mindestens aber zwei Erkennungs-Intervalle. Bestehende Netze bekommen das beim Update automatisch.
- Meldungstexte: „seit einer Stunde“ statt „seit 1 Stunden“.

## 0.8.0 – 2026-11-17

- Netze bearbeiten: „Bearbeiten“ unter „Netze & Crawler“ öffnet ein Panel mit allen Einstellungen
  (Name, Bereich, Ausnahmen, Intervalle, Ports, Offline-Schwellen, aktiv). Inventar und Verlauf bleiben erhalten;
  der Crawler muss nichts neu holen, die Änderung gilt ab dem nächsten geplanten Scan.
- Portscan-Intervall in Minuten, mindestens 15 Minuten (bisher mindestens 1 Stunde).
  API: neues Feld `portscan_interval_minutes`, `portscan_interval_hours` bleibt gültig; `scan_preset` in der Netz-Ansicht.
- Kommandozeile: `network update --id N …` ändert nur die angegebenen Einstellungen.

## 0.7.0 – 2026-11-17

- Inventar: Host-Details öffnen als Panel von rechts über der Liste statt ganz unten auf der Seite –
  auch bei langen Listen dort, wo man gerade ist. Schließen mit Esc, „Schließen“ oder Klick daneben;
  auf dem Handy bildschirmfüllend. Zeilen sind per Tastatur erreichbar (Tab, Enter).

## 0.6.1 – 2026-11-17

- `deploy/.env.example` setzte `NETCRAWL_VERSION=dev` und überdeckte damit die echte Versionsnummer.
  Wer `deploy/.env` daraus kopiert hat: die Zeile `NETCRAWL_VERSION=dev` dort entfernen.

## 0.6.0 – 2026-11-17

- Neues Design der Weboberfläche: Menü links (auf dem Handy oben), neue Seite **Übersicht** mit Kennzahlen,
  neuesten Ereignissen, Netzwerk-Status und Crawler-Status; „Netze & Crawler“ und „Administration“ zusammengefasst.
- Dunkles Design als Standard, Umschalter auf hell (merkt sich der Browser).
- Auf sehr breiten Bildschirmen bleibt die Oberfläche 1760 px breit und zentriert.
- Versionsnummer unten im Menü; feste Versionszählung mit `internal/version/VERSION` und diesem Changelog.

## 0.5.0 – 2026-11-17

- Host-Details im Inventar und eigene Hostnamen (#18).
- Neu gefundene Hosts werden sofort per Portscan geprüft (#17).

## 0.4.0 – 2026-11-15

- Crawler-Freigabe in der Oberfläche ändern, alte Installationen ersetzen, Server-Adresse einstellen (#16).
- Benachrichtigungen per Discord-Webhook (#15).
- Crawler-Installation per Einzeiler mit Einmal-Codes (#14).

## 0.3.0 – 2026-11-15

- Netze mit Zeitplan, Inventar und Änderungsmeldungen (#12, #13).

## 0.2.0 – 2026-11-15

- Zentraler Server mit PostgreSQL und Crawler-Agent (#9, #10).
- Weboberfläche zum Anmelden und lokale Testumgebung (#11).

## 0.1.0 – 2026-09-05

- Eigenständiger TCP-Connect-Scanner `netcrawler` mit CSV-/Markdown-Export.
- Service-Erkennung (TLS, HTTP-Titel, Banner, SSH-Host-Key) (#3, #4), Fehlerbehebungen (#1, #5, #6).
