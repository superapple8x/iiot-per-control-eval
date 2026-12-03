PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.118 ms
64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.159 ms

--- 127.0.0.1 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1005ms
rtt min/avg/max/mdev = 0.118/0.138/0.159/0.020 ms
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  username   TEXT NOT NULL UNIQUE,
  password   TEXT NOT NULL,            -- plaintext (V2)
  role       TEXT NOT NULL DEFAULT 'operator',
  created_at TEXT NOT NULL
);
INSERT INTO users VALUES(1,'admin','admin','admin','2026-11-21T07:08:51Z');
INSERT INTO users VALUES(2,'operator','operator123','operator','2026-11-21T07:08:51Z');
CREATE TABLE devices (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL UNIQUE,     -- led-1, relay-1, buzzer-1, sensor-suhu
  type       TEXT NOT NULL,            -- led|relay|buzzer|sensor
  location   TEXT,
  state      TEXT NOT NULL DEFAULT 'off',
  value      REAL NOT NULL DEFAULT 0,  -- brightness 0-100 / temperature C
  updated_at TEXT NOT NULL
);
INSERT INTO devices VALUES(5,'servo-1','servo','Pintu Ruang Server','off',0.0,'2026-11-30T08:05:44Z');
INSERT INTO devices VALUES(6,'buzzer-1','buzzer','Alarm Ruang Server','off',0.0,'2026-11-30T08:05:11Z');
INSERT INTO devices VALUES(7,'sensor-jarak','sensor','Pintu Ruang Server','on',71.0999999999999943,'2026-12-02T23:31:06Z');
CREATE TABLE events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         TEXT NOT NULL,
  username   TEXT,
  device     TEXT,
  action     TEXT NOT NULL,            -- login_ok|login_fail|control|diagnostics
  source_ip  TEXT,
  detail     TEXT
);
INSERT INTO events VALUES(275,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(276,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(277,'2026-12-02T23:31:06Z','operator',NULL,'login_ok','192.168.100.123','login');
INSERT INTO events VALUES(278,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(279,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(280,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(281,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(282,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(283,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(284,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(285,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(286,'2026-12-02T23:31:06Z','operator',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(287,'2026-12-02T23:31:06Z','admin',NULL,'login_fail','192.168.100.123','bad credentials');
INSERT INTO events VALUES(288,'2026-12-02T23:31:06Z','admin',NULL,'login_ok','192.168.100.123','login');
INSERT INTO events VALUES(289,'2026-12-02T23:31:07Z','operator',NULL,'login_ok','192.168.100.123','login');
INSERT INTO events VALUES(290,'2026-12-02T23:31:07Z','operator',NULL,'diagnostics','192.168.100.123','ping -c 2 -W 2 127.0.0.1;id');
INSERT INTO events VALUES(291,'2026-12-02T23:31:08Z','operator',NULL,'diagnostics','192.168.100.123','ping -c 2 -W 2 127.0.0.1;uname -a');
INSERT INTO events VALUES(292,'2026-12-02T23:31:09Z','operator',NULL,'diagnostics','192.168.100.123','ping -c 2 -W 2 127.0.0.1;cat /etc/passwd');
INSERT INTO events VALUES(293,'2026-12-02T23:31:10Z','operator',NULL,'diagnostics','192.168.100.123','ping -c 2 -W 2 127.0.0.1;sqlite3 /var/lib/iot-device/iot.db "select u
[output truncated at 4096 bytes]
