"""DorkHit yerlesik dork katalogu.

Kategoriler GHDB mantigina benzer ama daha genis bir kapsama sahiptir:
dosya sizintilari, kimlik bilgileri, bulut depoları, DevOps panelleri,
bug bounty ve OSINT sorgulari. `mode` alani dork'un hedefe nasil
uyarlanacagini belirler: site -> site:hedef, inurl -> inurl:hedef, global -> oldugu gibi.
"""

from __future__ import annotations

from ..models import Dork

RAW: list[dict] = []


def D(
    title: str,
    query: str,
    category: str,
    mode: str = "site",
    tags: tuple[str, ...] = (),
    severity: str = "medium",
    quick: bool = False,
    profiles: tuple[str, ...] = (),
    description: str = "",
) -> None:
    if quick and "quick" not in profiles:
        profiles = tuple(profiles) + ("quick",)
    RAW.append({
        "title": title,
        "query": query,
        "category": category,
        "mode": mode,
        "tags": list(tags),
        "severity": severity,
        "profiles": list(profiles),
        "description": description,
    })


# ---------------------------------------------------------------------------
# 1) Dizin Listeleme
# ---------------------------------------------------------------------------
CAT = "Dizin Listeleme"
D("Dizin listeleme - parent directory", 'intitle:"index of" "parent directory"', CAT, "site", ("listing",), "medium", quick=True)
for term, sev in [
    ("backup", "high"), ("backups", "high"), ("old", "low"), ("new", "low"),
    ("db", "high"), ("database", "high"), ("sql", "high"), ("dump", "high"),
    ("logs", "medium"), ("log", "medium"), ("config", "high"), ("conf", "medium"),
    ("backup files", "medium"), ("mail", "medium"), ("ftp", "medium"),
    ("private", "high"), ("secret", "high"), ("admin", "high"), ("cgi-bin", "medium"),
    ("uploads", "medium"), ("upload", "medium"), ("files", "low"), ("data", "low"),
    ("src", "medium"), ("source", "medium"), ("env", "high"), (".env", "high"),
    (".git", "critical"), (".svn", "high"), (".ssh", "critical"), ("passwd", "critical"),
    ("password", "high"), ("api", "high"), ("keys", "high"), ("docs", "low"),
    ("includes", "medium"), ("tmp", "low"), ("temp", "low"), ("test", "low"),
    ("vendor", "low"), ("node_modules", "low"), (".DS_Store", "medium"),
]:
    D(f'Dizin listeleme - "{term}"', f'intitle:"index of" "{term}"', CAT, "site", ("listing", term.strip(".")), sev)
D("Dizin listeleme - Turkce sayfalar", 'intitle:"index of" "parent directory"', CAT, "global", ("listing",), "low",
  profiles=("osint",))
D("Dizin listeleme - kok dizin", 'intitle:"index of" intext:"parent directory" intext:"backup"', CAT, "site", ("listing",), "medium")

# ---------------------------------------------------------------------------
# 2) Yedek & Eski Dosyalar
# ---------------------------------------------------------------------------
CAT = "Yedek & Eski Dosyalar"
D("Yedek dosya uzantilari", "ext:bkf | ext:bkp | ext:bak | ext:old | ext:backup", CAT, "site", ("backup",), "high", quick=True)
D("Yedek ve arsiv uzantilari (genis)", "ext:bak | ext:backup | ext:old | ext:orig | ext:save | ext:swp | ext:swo | ext:tmp | ext:~", CAT, "site", ("backup",), "high")
D("Sikistirilmis arsivler", "ext:zip | ext:rar | ext:7z | ext:tar | ext:gz | ext:tgz | ext:bz2 | ext:xz", CAT, "site", ("backup", "archive"), "medium")
D("SQL yedekleri", "ext:sql | ext:sql.gz | ext:sql.zip | ext:dmp | ext:dump", CAT, "site", ("backup", "database"), "critical", quick=True)
D("Veritabani dosyalari", "ext:dbf | ext:mdb | ext:accdb | ext:sqlite | ext:sqlite3 | ext:db", CAT, "site", ("backup", "database"), "high")
D("Yedek adli dosyalar", 'inurl:backup | inurl:backups | inurl:bak | inurl:old | inurl:copy | inurl:dump', CAT, "inurl", ("backup",), "medium")
D("Otomatik yedek isimleri", 'inurl:".bak" | inurl:"_bak" | inurl:"-backup" | inurl:".old" | inurl:".orig"', CAT, "inurl", ("backup",), "medium")
D("Veritabani yedek isimleri", 'inurl:backup.sql | inurl:dump.sql | inurl:database.sql | inurl:db.sql | inurl:backup.zip', CAT, "inurl", ("backup", "database"), "critical")
D("WordPress yedek dosyalari", "ext:sql.gz | ext:sql.zip | inurl:wp-config.bak | inurl:wp-content/backup", CAT, "site", ("backup", "wordpress"), "high")
D("Eski site kopyalari", 'inurl:old | inurl:site_old | inurl:website_old | inurl:old_site | inurl:dev | inurl:staging', CAT, "inurl", ("backup", "staging"), "low")
D("Yedek klasoru listeleri", 'intitle:"index of" inurl:/backup/ | intitle:"index of" inurl:/backups/', CAT, "inurl", ("backup", "listing"), "high")
D("Sikistirilmis kaynak kod", "ext:zip | ext:tar.gz | ext:rar", CAT, "site", ("backup", "source"), "low")
D("Editor gecici dosyalari", "ext:swp | ext:swo | ext:tmp | ext:bak | ext:orig", CAT, "site", ("backup",), "medium")
D("Config yedekleri", "inurl:config.bak | inurl:web.config.bak | inurl:.env.bak | inurl:settings.py.bak", CAT, "inurl", ("backup", "config"), "high")
D("Log yedekleri", "ext:log.1 | ext:log.old | ext:log.gz | inurl:access.log. | inurl:error.log.", CAT, "site", ("backup", "logs"), "medium")
add = D  # kisaltma

# ---------------------------------------------------------------------------
# 3) Yapilandirma & Sirlar
# ---------------------------------------------------------------------------
CAT = "Yapilandirma & Sirlar"
D("Ortam degiskeni dosyalari (.env)", "ext:env | ext:env.local | inurl:.env | inurl:.env.production | inurl:.env.backup", CAT, "site", ("config", "secret", "env"), "critical", quick=True)
D("Genel yapilandirma dosyalari", "ext:xml | ext:conf | ext:cnf | ext:reg | ext:inf | ext:rdp | ext:cfg | ext:txt | ext:ora | ext:ini", CAT, "site", ("config",), "medium", quick=True)
D("YAML/TOML yapilandirmalari", "ext:yml | ext:yaml | ext:toml | ext:properties | ext:prop", CAT, "site", ("config",), "medium")
D("JSON yapilandirma ve anahtar dosyalari", "ext:json inurl:config | ext:json inurl:credentials | ext:json inurl:service-account | ext:json inurl:firebase", CAT, "site", ("config", "secret"), "high")
D(".git klasoru ve config", 'inurl:"/.git" | inurl:".git/config" | inurl:".git/HEAD"', CAT, "inurl", ("config", "git", "secret"), "critical", quick=True)
D(".git indeks sizintisi", 'inurl:"/.git/index" | inurl:"/.git/logs" | inurl:"/.git/refs"', CAT, "inurl", ("config", "git"), "high")
D("SVN ve mercurial klasorleri", 'inurl:"/.svn" | inurl:".svn/entries" | inurl:"/.hg"', CAT, "inurl", ("config", "source"), "high")
D(".htaccess ve .htpasswd", 'inurl:".htaccess" | inurl:".htpasswd" | inurl:".htpasswd.bak"', CAT, "inurl", ("config", "secret"), "high")
D("Web sunucu yapilandirmalari", "filetype:conf inurl:nginx | filetype:conf inurl:apache | filetype:conf inurl:httpd | filetype:config apache", CAT, "site", ("config",), "medium")
D("SSH ozel anahtarlari", 'ext:pem | ext:key | inurl:id_rsa | inurl:id_dsa | inurl:id_ed25519 | inurl:authorized_keys', CAT, "site", ("secret", "ssh"), "critical")
D("SSH anahtar basliklari", '"BEGIN RSA PRIVATE KEY" | "BEGIN OPENSSH PRIVATE KEY" | "BEGIN PRIVATE KEY" | "BEGIN DSA PRIVATE KEY"', CAT, "global", ("secret", "ssh"), "critical", profiles=("creds",))
D("AWS kimlik bilgileri", '"AWS_ACCESS_KEY_ID" | "aws_secret_access_key" | "AKIA" intext:secret', CAT, "global", ("secret", "cloud", "aws"), "critical", profiles=("creds",))
D("AWS yapilandirma dosyalari", 'inurl:.aws/credentials | inurl:credentials intext:aws_access_key_id | ext:ini intext:aws_secret_access_key', CAT, "global", ("secret", "cloud", "aws"), "critical")
D("Google servis hesabi anahtarlari", '"type": "service_account" "private_key" filetype:json', CAT, "global", ("secret", "cloud", "gcp"), "critical", profiles=("creds",))
D("Firebase ve Google API anahtarlari", '"AIza" "firebase" | intext:"api_key" intext:"AIza"', CAT, "global", ("secret", "api", "google"), "high")
D("Slack ve webhook tokenlari", '"xoxb-" | "xoxp-" | "hooks.slack.com/services/"', CAT, "global", ("secret", "token"), "critical", profiles=("creds",))
D("GitHub tokenlari ve anahtarlari", '"ghp_" | "github_pat_" | "gho_"', CAT, "global", ("secret", "token", "github"), "critical", profiles=("creds",))
D("Stripe ve odeme anahtarlari", '"sk_live_" | "rk_live_" | "pk_live_"', CAT, "global", ("secret", "payment"), "critical", profiles=("creds",))
D("Twilio, SendGrid ve Mailgun anahtarlari", '"SG." intext:"sendgrid" | "AC" intext:"twilio" | "key-" intext:"mailgun"', CAT, "global", ("secret", "api"), "high")
D("WP-Cron ve WordPress yapilandirma", 'inurl:wp-config.php | inurl:wp-config.bak | inurl:wp-config.txt | inurl:wp-config.php~', CAT, "inurl", ("config", "wordpress", "secret"), "high", quick=True)
D("Konteyner ve orkestrasyon sir dosyalari", 'inurl:.docker/config.json | inurl:docker-compose.yml | inurl:docker-compose.yaml | inurl:kubeconfig | inurl:.kube/config', CAT, "site", ("config", "docker", "secret"), "high")
D("PHP bilgi ve ayar dosyalari", 'inurl:php.ini | inurl:phpinfo.php | ext:ini intext:display_errors', CAT, "site", ("config", "php"), "medium")
D("Olasi parola ve sir dosyalari", 'inurl:passwd.txt | inurl:password.txt | inurl:secrets.txt | inurl:credentials.txt | inurl:secret.txt | inurl:htpasswd', CAT, "inurl", ("secret", "creds"), "high")
D("Apache/nginx kullanici dosyalari", 'inurl:.htpasswd | inurl:.htaccess | inurl:auth.conf | inurl:basic_auth', CAT, "site", ("config", "secret"), "medium")
D("Terraform ve altyapi durum dosyalari", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars | inurl:cloudformation.yaml', CAT, "site", ("config", "cloud", "secret"), "high")
D("CI/CD degisken dosyalari", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:.travis.yml | inurl:.circleci/config.yml | inurl:.github/workflows', CAT, "site", ("config", "devops"), "medium")
D("Uygulama ayar dosyalari", 'inurl:settings.py | inurl:settings.json | inurl:application.properties | inurl:application.yml | inurl:appsettings.json | inurl:web.config', CAT, "site", ("config",), "medium")

# ---------------------------------------------------------------------------
# 4) Kimlik Bilgileri
# ---------------------------------------------------------------------------
CAT = "Kimlik Bilgileri"
D("Parola iceren dosyalar", 'intext:"password" (ext:txt | ext:log | ext:csv | ext:xls | ext:xlsx | ext:doc | ext:docx | ext:pdf)', CAT, "site", ("creds", "secret"), "critical", quick=True)
D("Parola/anahtar iceren metin dosyalari", 'intext:"password =" | intext:"password:" | intext:"passwd:" | intext:"pwd=" ext:log | ext:txt | ext:ini | ext:conf', CAT, "site", ("creds",), "high")
D("Kullanici adi listeleri", 'ext:txt inurl:users | ext:csv inurl:users | ext:txt inurl:usernames | ext:txt inurl:emails', CAT, "site", ("creds", "osint"), "high")
D("Parola listeleri", 'ext:txt inurl:passwords | ext:txt inurl:passlist | ext:txt inurl:wordlist | ext:txt inurl:rockyou', CAT, "site", ("creds",), "high")
D("Kisisel veri dosyalari", 'ext:csv | ext:xls | ext:xlsx intext:"email" intext:"phone" | intext:"password" intext:"username"', CAT, "site", ("creds", "pii"), "high")
D("CSV veri tabani sizintilari", 'ext:csv ("email" | "password" | "username" | "telefon" | "sifre")', CAT, "site", ("creds", "pii"), "high")
D("Musteri ve calisan listeleri", 'ext:xls | ext:xlsx | ext:csv ("musteri" | "calisan" | "personel" | "customer" | "employee" | "client")', CAT, "site", ("pii", "creds"), "medium")
D("Sifre sifirla ve token URLleri", 'inurl:reset-password | inurl:password-reset | inurl:set-password | inurl:token= | inurl:activation', CAT, "inurl", ("creds", "auth"), "medium")
D("JWT ve bearer tokenlar", 'intext:"eyJ" intext:"Bearer" | intext:"Authorization: Bearer" | intext:"jsonwebtoken"', CAT, "site", ("creds", "token"), "high")
D("API anahtari iceren dosyalar", 'intext:"api_key" | intext:"apikey" | intext:"api_secret" | intext:"access_token" (ext:env | ext:js | ext:json | ext:yml | ext:txt | ext:conf)', CAT, "site", ("creds", "api"), "high")
D("Veritabani baglanti dizeleri", 'intext:"jdbc:" | intext:"mongodb://" | intext:"mysql://" | intext:"postgres://" | intext:"redis://" | intext:"Data Source="', CAT, "site", ("creds", "database"), "high")
D("Parola hash dosyalari", 'inurl:passwd | inurl:shadow | intext:"$2y$" | intext:"$1$" ext:txt', CAT, "site", ("creds",), "high")
D("Sohbet ve yapay zeka API anahtarlari", '"sk-" intext:"openai" | "sk-ant-" | "hf_" intext:"huggingface"', CAT, "global", ("creds", "api"), "high", profiles=("creds",))
D("Ozel anahtar ve sertifika dosyalari", 'ext:p12 | ext:pfx | ext:jks | ext:keystore | ext:pem intext:"PRIVATE KEY"', CAT, "site", ("creds", "secret"), "high")
D("Config dosyalarinda sifre", 'inurl:config intext:password | inurl:config intext:passwd | inurl:settings intext:password', CAT, "site", ("creds", "config"), "high")
D("FTP kimlik bilgileri", 'intext:"ftp://" intext:"@" | intext:"ftp_user" | intext:"ftp_password"', CAT, "site", ("creds",), "high")

# ---------------------------------------------------------------------------
# 5) Veritabani & Loglar
# ---------------------------------------------------------------------------
CAT = "Veritabani & Loglar"
D("Log dosyalari", "ext:log", CAT, "site", ("logs",), "medium", quick=True)
D("Erisim ve hata loglari", 'inurl:access.log | inurl:error.log | inurl:debug.log | inurl:app.log | inurl:server.log', CAT, "inurl", ("logs",), "high")
D("Log dosyasi icerikleri", '"PHP Warning" | "PHP Fatal error" | "Stack trace" | "Traceback (most recent call last)" ext:log', CAT, "site", ("logs", "errors"), "medium")
D("SQL hata mesajlari", 'intext:"sql syntax near" | intext:"syntax error has occurred" | intext:"incorrect syntax near" | intext:"unexpected end of SQL command" | intext:"Warning: mysql_connect()" | intext:"Warning: mysql_query()" | intext:"Warning: pg_connect()"', CAT, "site", ("errors", "sqli"), "high", quick=True)
D("MySQL hata mesajlari", 'intext:"You have an error in your SQL syntax" | intext:"mysql_fetch_array()" | intext:"mysql_num_rows()" | intext:"supplied argument is not a valid MySQL"', CAT, "site", ("errors", "sqli"), "medium")
D("PostgreSQL ve MSSQL hatalari", 'intext:"PostgreSQL query failed" | intext:"pg_query()" | intext:"Microsoft OLE DB Provider for SQL Server" | intext:"Unclosed quotation mark after the character string"', CAT, "site", ("errors", "sqli"), "medium")
D("Oracle hata mesajlari", 'intext:"ORA-00933" | intext:"ORA-01756" | intext:"ORA-00921" | intext:"ORA-06512"', CAT, "site", ("errors", "sqli"), "medium")
D("phpMyAdmin kurulumlari", 'inurl:phpmyadmin | intitle:phpMyAdmin | inurl:pma | inurl:mysqladmin', CAT, "inurl", ("database", "admin"), "medium")
D("Adminer ve yonetim arayuzleri", 'inurl:adminer.php | intitle:Adminer | inurl:adminer | intitle:"phpPgAdmin" | intitle:"phpMyAdmin"', CAT, "inurl", ("database", "admin"), "medium")
D("Phpinfo ve ortam bilgisi", 'ext:php intitle:phpinfo "published by the PHP Group"', CAT, "site", ("info", "php"), "medium", quick=True)
D("Dosya yukleme klasorleri", 'intitle:"index of" inurl:upload | intitle:"index of" inurl:uploads | intitle:"index of" inurl:files', CAT, "inurl", ("listing",), "medium")
D("Web sunucu durum sayfalari", 'intitle:"Apache Status" | intitle:"Apache2 Ubuntu Default Page" | intitle:"Welcome to nginx" | intitle:"IIS Windows Server"', CAT, "site", ("info", "server"), "low")
D("Sunucu durum ve istatistik", 'inurl:server-status | inurl:server-info | intitle:"Apache Server Status" | inurl:nginx_status', CAT, "site", ("info", "server"), "medium")
D("Veritabani yonetim panelleri", 'intitle:"phpMyAdmin" inurl:index.php | intitle:"Mongo Express" | intitle:"CouchDB" | intitle:"Elasticsearch"', CAT, "global", ("database", "admin"), "medium", profiles=("admin",))
D("Elasticsearch ve Kibana", 'intitle:"Kibana" inurl:app/kibana | intitle:"elastic" inurl:_cat/indices | inurl:9200/_cat', CAT, "site", ("database", "devops"), "medium")
D("Hata ayiklama ve stack trace", 'intext:"Fatal error" | intext:"Uncaught exception" | intext:"Whoops, looks like something went wrong" | intitle:"500 Internal Server Error"', CAT, "site", ("errors",), "low")

# ---------------------------------------------------------------------------
# 6) Dokumanlar
# ---------------------------------------------------------------------------
CAT = "Dokumanlar"
D("Ofis ve belge dosyalari", "ext:doc | ext:docx | ext:xls | ext:xlsx | ext:ppt | ext:pptx | ext:pdf | ext:odt | ext:rtf | ext:csv", CAT, "site", ("docs",), "medium")
D("PDF belgeleri", "filetype:pdf", CAT, "site", ("docs",), "low")
D("Gizli/ozel ibareli belgeler", '"not for distribution" | "confidential" | "employee only" | "proprietary" | "top secret" | "classified" | "trade secret" | "internal use only" | "gizli" | "ozeldir"', CAT, "site", ("docs", "secret"), "high", quick=True)
D("Gizli belge + uzanti", '"confidential" | "gizli" | "internal use only" | "not for distribution" (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', CAT, "site", ("docs", "secret"), "high")
D("Fatura, sozlesme ve teklifler", '("fatura" | "sozlesme" | "teklif" | "invoice" | "contract" | "proposal") (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)', CAT, "site", ("docs", "osint"), "low")
D("CV ve is basvurulari", '("ozgecmis" | "resume" | "curriculum vitae" | "CV") (ext:pdf | ext:doc | ext:docx)', CAT, "site", ("docs", "osint"), "low")
D("E-posta ve telefon iceren belgeler", '("email" | "e-posta" | "telefon" | "phone" | "mobile") (ext:csv | ext:xls | ext:xlsx)', CAT, "site", ("docs", "pii"), "medium")
D("Teknik semalar ve cizimler", 'ext:dwg | ext:dxf | ext:step | ext:stp | ext:iges', CAT, "site", ("docs",), "low")
D("Sunum dosyalari", "filetype:pptx | filetype:ppt | filetype:odp", CAT, "site", ("docs",), "low")
D("Taranmis belgeler", 'inurl:scan | inurl:belge | inurl:document | inurl:arsiv', CAT, "inurl", ("docs", "osint"), "low")
D("Yedeklenmis dokumanlar", "ext:pdf.bak | ext:doc.bak | ext:xls.bak | ext:pdf~ | ext:doc~", CAT, "site", ("docs", "backup"), "medium")

# ---------------------------------------------------------------------------
# 7) Giris & Yonetim Panelleri
# ---------------------------------------------------------------------------
CAT = "Giris & Yonetim Panelleri"
D("Giris sayfalari", 'inurl:login | inurl:signin | intitle:Login | intitle:"Sign in" | inurl:auth', CAT, "site", ("admin", "login"), "medium")
D("Yonetici girisleri", 'inurl:admin | inurl:adminlogin | inurl:administrator | intitle:Admin | inurl:admin.php', CAT, "site", ("admin", "login"), "medium")
D("Yonetim panelleri", 'intitle:admin | intitle:"Admin Panel" | intitle:"Control Panel" | intitle:"Yonetim Paneli" | intitle:"Dashboard" inurl:admin', CAT, "site", ("admin",), "high", quick=True)
D("Kullanici portallari", 'inurl:portal | inurl:userportal | inurl:memberlogin | inurl:loginpanel | inurl:cpanel | inurl:webmail', CAT, "site", ("admin", "login"), "low")
D("Sifremi unuttum sayfalari", 'inurl:forgot | inurl:forgot-password | inurl:password-reset | intitle:"Forgot Password" | intitle:"Sifremi Unuttum"', CAT, "site", ("auth", "login"), "low")
D("Kayit sayfalari", 'inurl:signup | inurl:register | intitle:Signup | intitle:"Register" | inurl:kayit', CAT, "site", ("auth",), "low")
D("WordPress giris ve yonetim", 'inurl:wp-admin | inurl:wp-login.php | intitle:"WordPress" inurl:login', CAT, "site", ("admin", "wordpress"), "medium", quick=True)
D("phpMyAdmin girisleri", 'intitle:phpMyAdmin | intitle:"phpMyAdmin" inurl:index.php | inurl:phpmyadmin/index.php', CAT, "global", ("admin", "database"), "medium", profiles=("admin",))
D("Jira, Confluence ve Atlassian", 'site:atlassian.net | inurl:jira/login | inurl:confluence/login | intitle:"Jira" | intitle:"Confluence"', CAT, "global", ("admin", "devops", "saas"), "low", profiles=("admin",))
D("Jenkins, GitLab ve CI panelleri", 'intitle:"Dashboard [Jenkins]" | intitle:"GitLab" | intitle:"GitLab Community Edition" | inurl:/users/sign_in', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Grafana, Prometheus ve izleme", 'intitle:"Grafana" | intitle:"Prometheus Time Series Collection and Processing Server" | inurl:/graph/d/ | inurl:9090/graph', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Kibana ve elastik paneller", 'intitle:"Kibana" | intitle:"Elastic" inurl:app/kibana | inurl:5601/app/kibana', CAT, "global", ("admin", "devops"), "medium", profiles=("admin",))
D("Docker, Portainer ve Kubernetes panelleri", 'intitle:Portainer | intitle:"Kubernetes Dashboard" | inurl:8443/#!/login | intitle:"Rancher"', CAT, "global", ("admin", "devops", "cloud"), "medium", profiles=("admin",))
D("Router ve cihaz arayuzleri", 'intitle:"RouterOS" | intitle:"MikroTik" | intitle:"OpenWrt" | intitle:"pfSense" | intitle:"FortiGate" | intitle:"Sophos"', CAT, "global", ("admin", "iot", "network"), "medium", profiles=("admin",))
D("Kamera ve NVR arayuzleri", 'intitle:"Network Camera" | intitle:"Hikvision" | intitle:"Dahua" | intitle:"Live View" | inurl:view/index.shtml', CAT, "global", ("admin", "iot", "camera"), "high", profiles=("admin",))
D("Yazici ve tarayici arayuzleri", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"Printer" inurl:hp/device | inurl:ipp', CAT, "global", ("admin", "iot"), "low", profiles=("admin",))
D("Tomcat ve uygulama sunucusu yoneticisi", 'intitle:"Tomcat Manager" | inurl:/manager/html | intitle:"JBoss" | inurl:jmx-console | intitle:"WebLogic"', CAT, "global", ("admin", "server"), "high", profiles=("admin",))
D("Spring Boot actuator", 'inurl:/actuator | inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/mappings', CAT, "site", ("admin", "api", "devops"), "high")
D("Swagger ve API dokumantasyonu", 'intitle:"Swagger UI" | inurl:swagger-ui.html | inurl:/swagger/index.html | inurl:/api-docs | inurl:/v2/api-docs | inurl:/openapi.json', CAT, "site", ("admin", "api"), "medium", quick=True)
D("GraphQL arayuzleri", 'inurl:graphql | inurl:graphiql | inurl:playground | intitle:"GraphiQL"', CAT, "site", ("api",), "medium")
D("Redmine, Trac ve proje panelleri", 'intitle:"Redmine" | intitle:"Trac" | inurl:/projects | intitle:"MantisBT"', CAT, "global", ("admin", "devops"), "low", profiles=("admin",))
D("Webmail ve posta arayuzleri", 'intitle:"Roundcube Webmail" | intitle:"Webmail" | inurl:roundcube | inurl:squirrelmail | intitle:"Zimbra"', CAT, "global", ("admin", "mail"), "low", profiles=("admin",))
D("VPN ve uzak erisim panelleri", 'intitle:"GlobalProtect" | intitle:"Fortinet" | intitle:"SSL VPN" | inurl:/remote/login | inurl:/dana-na/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("Citrix ve uzak masaustu", 'intitle:"Citrix" | inurl:/Citrix/StoreWeb | intitle:"Remote Desktop Web Access" | inurl:/RDWeb/', CAT, "global", ("admin", "network"), "medium", profiles=("admin",))
D("NVR ve DVR girisleri", 'intitle:"DVR" inurl:login | intitle:"NVR" inurl:login | inurl:/login.asp | intitle:"Web Viewer"', CAT, "global", ("admin", "iot", "camera"), "medium", profiles=("admin",))

# ---------------------------------------------------------------------------
# 8) Web Sunucu & Hata Mesajlari / Bilgi
# ---------------------------------------------------------------------------
CAT = "Web Sunucu & Hata Mesajlari"
D("Apache sunucu bilgisi", 'intitle:"Apache2 Debian Default Page" | intitle:"Apache HTTP Server Test Page" | "Apache Server at"', CAT, "site", ("server", "info"), "low")
D("IIS ve Windows sunucu bilgisi", 'intitle:"IIS Windows Server" | intitle:"Internet Information Services" | inurl:iisstart.htm', CAT, "site", ("server", "info"), "low")
D("Nginx varsayilan sayfasi", 'intitle:"Welcome to nginx!" | intitle:"Welcome to OpenResty!"', CAT, "global", ("server", "info"), "low")
D("PHP hata mesajlari", 'intext:"PHP Parse error" | intext:"PHP Warning" | intext:"PHP Fatal error" | intext:"on line" ext:php', CAT, "site", ("errors", "php"), "medium")
D("ASP.NET hata ve izleme", 'intext:"Server Error in" "Application" | intext:"ASP.NET_SessionId" | intext:"__VIEWSTATE" | intext:"YSOD"', CAT, "site", ("errors", "aspnet"), "medium")
D("Django ve Python hatalari", 'intext:"DisallowedHost at" | intext:"Traceback (most recent call last)" intext:"django" | intext:"DEBUG = True"', CAT, "site", ("errors", "python"), "high")
D("Ruby on Rails hatalari", 'intext:"Rails.root:" | intext:"ActionController::RoutingError" | intext:"ActiveRecord::RecordNotFound"', CAT, "site", ("errors", "rails"), "medium")
D("Java hata ve stack trace", 'intext:"java.lang.NullPointerException" | intext:"org.springframework" intext:"Exception" | intext:"HTTP Status 500"', CAT, "site", ("errors", "java"), "low")
D("Dosya yolu ifsasi (path disclosure)", 'intext:"Warning: include(" | intext:"Warning: require(" | intext:"Fatal error: require_once()" | intext:"failed to open stream:"', CAT, "site", ("errors", "lfi"), "medium")
D("Ortam ve hata ayiklama modu", 'intext:"DEBUG=True" | intext:"APP_DEBUG=true" | intitle:"Whoops!" | intext:"An application error occurred on the server"', CAT, "site", ("errors", "config"), "high")

# ---------------------------------------------------------------------------
# 9) Cihazlar & IoT
# ---------------------------------------------------------------------------
CAT = "Cihazlar & IoT"
D("Ag ve router arayuzleri", 'intitle:"RouterOS" | intitle:"MikroTik RouterOS" | intitle:"pfSense" | intitle:"OpenWrt" | intitle:"DD-WRT" | intitle:"NETGEAR"', CAT, "global", ("iot", "network"), "medium")
D("IP kameralar", 'intitle:"Network Camera" | inurl:/view/view.shtml | inurl:/cgi-bin/mjpg | intitle:"IP Camera" | intitle:"Axis"', CAT, "global", ("iot", "camera"), "high")
D("Hikvision ve Dahua", 'intitle:"Hikvision" | intitle:"Dahua" | inurl:/doc/page/login.asp | inurl:/RPC2_Login', CAT, "global", ("iot", "camera"), "high")
D("Yazicilar", 'intitle:"HP LaserJet" | intitle:"Web Image Monitor" | intitle:"CUPS" | inurl:/printers | intitle:"Lexmark"', CAT, "global", ("iot", "printer"), "low")
D("Endustriyel kontrol sistemleri", 'intitle:"SCADA" | intitle:"PLC" | intitle:"Siemens" inurl:portal | intitle:"WAGO" | intitle:"Modbus"', CAT, "global", ("iot", "ics"), "high", profiles=("osint", "admin"))
D("NAS ve depolama cihazlari", 'intitle:"Synology DiskStation" | intitle:"QNAP" | intitle:"WD My Cloud" | intitle:"TrueNAS" | intitle:"FreeNAS"', CAT, "global", ("iot", "storage"), "medium")
D("Yazici ve tarayici web arayuzu", 'intitle:"HP" inurl:hp/device | inurl:/ipp/print | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("Yazici ve tarayici arayuzleri (marka)", 'intitle:"HP LaserJet" | intitle:"Canon" inurl:remoteui | intitle:"Epson" inurl:webcontrol', CAT, "global", ("iot", "printer"), "low")
D("UPS ve guc cihazlari", 'intitle:"APC" inurl:login | intitle:"Eaton" | intitle:"UPS" inurl:status | intitle:"Tripp Lite"', CAT, "global", ("iot",), "medium")
D("VoIP ve telefon sistemleri", 'intitle:"Grandstream" | intitle:"Yealink" | intitle:"FreePBX" | intitle:"Asterisk" inurl:admin | intitle:"3CX"', CAT, "global", ("iot", "voip"), "medium")

# ---------------------------------------------------------------------------
# 10) Bulut & Depolama
# ---------------------------------------------------------------------------
CAT = "Bulut & Depolama"
D("Amazon S3 bucketlari (hedef adiyla)", 'site:s3.amazonaws.com "{name}" | site:*.s3.amazonaws.com "{domain}" | site:s3.amazonaws.com "{domain}"', CAT, "global", ("cloud", "aws", "bucket"), "high", quick=True)
D("Amazon S3 acik bucket listeleme", 'intitle:"index of" "s3.amazonaws.com" | inurl:s3.amazonaws.com inurl:index', CAT, "global", ("cloud", "aws", "listing"), "medium", profiles=("exposed",))
D("Google Cloud Storage bucketlari", 'site:storage.googleapis.com "{name}" | site:storage.googleapis.com "{domain}"', CAT, "global", ("cloud", "gcp", "bucket"), "high")
D("Google Cloud Storage listeleme", 'intitle:"index of" "storage.googleapis.com" | inurl:storage.googleapis.com inurl:xml', CAT, "global", ("cloud", "gcp", "listing"), "medium", profiles=("exposed",))
D("Azure Blob Storage", 'site:blob.core.windows.net "{name}" | site:blob.core.windows.net "{domain}"', CAT, "global", ("cloud", "azure", "bucket"), "high")
D("DigitalOcean Spaces", 'site:digitaloceanspaces.com "{domain}" | site:digitaloceanspaces.com "{name}"', CAT, "global", ("cloud", "bucket"), "medium")
D("Firebase ve veritabanlari", 'site:firebaseio.com "{name}" | inurl:firebaseio.com | intitle:"Firebase" inurl:database', CAT, "global", ("cloud", "firebase"), "medium")
D("Cloudfront ve CDN dagitimlari", 'site:cloudfront.net "{name}" | site:cloudfront.net "{domain}"', CAT, "global", ("cloud", "cdn"), "low")
D("Bulut depolama dosyalari", 'inurl:dropbox.com/s | inurl:drive.google.com/file | inurl:onedrive.live.com | inurl:docs.google.com/document', CAT, "global", ("cloud", "osint"), "low", profiles=("osint",))
D("Google Drive ve Docs paylasimlari", 'site:docs.google.com "{domain}" | site:drive.google.com "{domain}"', CAT, "global", ("cloud", "osint"), "medium", profiles=("osint",))
D("Bulut yapilandirma ve durum dosyalari", 'inurl:.s3.amazonaws.com intext:list-type=2 | inurl:blob.core.windows.net intext:comp=list', CAT, "global", ("cloud", "bucket"), "medium", profiles=("exposed",))
D("Acik bucket indeksleri", 'intitle:"index of" inurl:s3 | intitle:"index of" inurl:storage.googleapis.com | intitle:"index of" inurl:blob.core.windows.net', CAT, "global", ("cloud", "listing"), "medium", profiles=("exposed",))

# ---------------------------------------------------------------------------
# 11) DevOps & Altyapi
# ---------------------------------------------------------------------------
CAT = "DevOps & Altyapi"
D("Jenkins panelleri ve isler", 'intitle:"Dashboard [Jenkins]" | inurl:jenkins | inurl:/job/ | intitle:"Jenkins"', CAT, "site", ("devops", "admin"), "medium")
D("Grafana panelleri", 'intitle:"Grafana" | inurl:/d/ | inurl:/graph/ | inurl:login intext:Grafana', CAT, "site", ("devops", "admin"), "medium")
D("Kibana ve Elasticsearch", 'intitle:"Kibana" | inurl:app/kibana | inurl:_plugin/kibana | inurl:9200/_cat/indices', CAT, "site", ("devops", "database"), "medium")
D("Prometheus ve metrikler", 'intitle:"Prometheus Time Series Collection and Processing Server" | inurl:9090/graph | inurl:9090/targets | intext:"Prometheus" inurl:metrics', CAT, "site", ("devops",), "medium")
D("Docker ve Portainer", 'intitle:Portainer | inurl:portainer | intitle:"Docker" inurl:containers | inurl:2375/version | inurl:2375/containers/json', CAT, "site", ("devops", "docker"), "medium")
D("Kubernetes panelleri ve API", 'intitle:"Kubernetes Dashboard" | inurl:api/v1/namespaces | inurl:kubernetes | intext:"kubeconfig"', CAT, "site", ("devops", "k8s"), "medium")
D("Swagger, OpenAPI ve API dokumanlari", 'inurl:swagger | inurl:swagger-ui | inurl:api-docs | inurl:openapi.json | inurl:swagger.json | inurl:redoc', CAT, "site", ("api", "devops"), "medium")
D("GraphQL uclari", 'inurl:graphql | inurl:graphiql | inurl:__graphql | inurl:altair', CAT, "site", ("api",), "medium")
D("Traefik dashboard", 'intitle:traefik inurl:8080/dashboard | intitle:"Traefik" inurl:dashboard', CAT, "site", ("devops",), "low")
D("SonarQube, Nexus ve Artifactory", 'intitle:"SonarQube" | intitle:"Nexus Repository Manager" | intitle:"JFrog" | inurl:/artifactory/', CAT, "global", ("devops", "admin"), "low", profiles=("devops",))
D("RabbitMQ, Redis ve MQ panelleri", 'intitle:"RabbitMQ Management" | intitle:"Redis" inurl:redis | intitle:"Kafka" inurl:kafka | inurl:15672/', CAT, "global", ("devops", "database"), "medium", profiles=("admin",))
D("Spring Boot actuator uclari", 'inurl:/actuator/env | inurl:/actuator/heapdump | inurl:/actuator/health | inurl:/actuator/mappings | inurl:/jolokia/', CAT, "site", ("devops", "api", "java"), "high")
D("CI/CD ve pipeline dosyalari", 'inurl:.gitlab-ci.yml | inurl:Jenkinsfile | inurl:docker-compose.yml | inurl:docker-compose.yaml', CAT, "site", ("devops", "config"), "low")
D("Kubernetes ve Docker sir dosyalari", 'inurl:.docker/config.json | inurl:.kube/config | inurl:kubeconfig | inurl:docker.sock', CAT, "site", ("devops", "secret"), "high")
D("Terraform durum dosyalari", 'ext:tfstate | inurl:terraform.tfstate | inurl:terraform.tfvars', CAT, "site", ("devops", "cloud", "secret"), "high")
D("Jupyter notebook sunuculari", 'intitle:"Jupyter Notebook" | inurl:/tree? | intitle:"Jupyter" inurl:login | inurl:8888/tree', CAT, "global", ("devops", "admin"), "medium", profiles=("admin",))
D("Kod kalite ve repo panelleri", 'intitle:"Gitea" | intitle:"Gogs" | intitle:"Bitbucket" | intitle:"Phabricator" | intitle:"Gerrit"', CAT, "global", ("devops", "admin"), "low", profiles=("admin",))
D("Mesaj kuyrugu ve cache panelleri", 'intitle:"Celery" | intitle:"Flower" | inurl:flower | intitle:"Memcached" | intitle:"CouchDB"', CAT, "global", ("devops",), "low", profiles=("admin",))

# ---------------------------------------------------------------------------
# 12) Kaynak Kod & Sizinti
# ---------------------------------------------------------------------------
CAT = "Kaynak Kod & Sizinti"
D("GitHub'da hedefe ait kod", 'site:github.com "{domain}" | site:github.com "{name}"', CAT, "global", ("source", "github", "osint"), "medium", quick=True)
D("GitLab ve Bitbucket kodlari", 'site:gitlab.com "{domain}" | site:bitbucket.org "{domain}" | site:github.com "{domain}" password', CAT, "global", ("source", "osint"), "medium")
D("Paste sitelerinde hedef", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:justpaste.it "{domain}" | site:rentry.co "{domain}" | site:controlc.com "{domain}"', CAT, "global", ("source", "osint", "paste"), "medium")
D("Kod paylasim sitelerinde hedef", 'site:ideone.com "{domain}" | site:codepen.io "{domain}" | site:jsfiddle.net "{domain}" | site:replit.com "{domain}" | site:gist.github.com "{domain}"', CAT, "global", ("source", "osint"), "medium")
D("StackOverflow ve forumlarda hedef", 'site:stackoverflow.com "{domain}" | site:serverfault.com "{domain}" | site:superuser.com "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Forgejo/Gitea uzerinde hedef", 'site:gitea.com "{domain}" | site:codeberg.org "{domain}" | site:sourceforge.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Exposed kaynak kod dosyalari", 'inurl:src/main/java | inurl:src/app | inurl:.php.bak | inurl:.jsp.bak | inurl:.aspx.bak', CAT, "site", ("source", "backup"), "low")
D("Kaynak haritalari ve paket dosyalari", 'inurl:.map | inurl:webpack | inurl:bundle.js.map', CAT, "site", ("source",), "low")
D("Yapilandirma ve kaynak dosyalarinda parola", 'inurl:config intext:password | inurl:settings intext:password | inurl:.env intext:password', CAT, "site", ("source", "creds"), "high")
D("Hedefin dokumantasyon ve wiki sayfalari", 'site:readthedocs.io "{name}" | site:notion.site "{domain}" | site:confluence.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Hedefin Trello ve proje panolari", 'site:trello.com "{domain}" | site:trello.com "{name}" | site:*.atlassian.net "{domain}"', CAT, "global", ("source", "osint"), "low")
D("Google Docs ve Sheets sizintilari", 'site:docs.google.com "{domain}" | site:docs.google.com "{name}" | site:drive.google.com "{domain}"', CAT, "global", ("source", "osint"), "medium")

# ---------------------------------------------------------------------------
# 13) OSINT & Sosyal
# ---------------------------------------------------------------------------
CAT = "OSINT & Sosyal"
D("LinkedIn calisanlari", 'site:linkedin.com/in "{domain}" | site:linkedin.com/company "{name}" | site:linkedin.com "at {name}"', CAT, "global", ("osint", "social"), "low")
D("Sosyal medya hesaplari", 'site:twitter.com "{name}" | site:x.com "{name}" | site:instagram.com "{name}" | site:facebook.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("YouTube ve video icerikleri", 'site:youtube.com "{domain}" | site:youtube.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("Reddit ve forum tartismalari", 'site:reddit.com "{domain}" | site:reddit.com "{name}" | site:news.ycombinator.com "{name}"', CAT, "global", ("osint", "social"), "low")
D("E-posta adresleri", '"{domain}" "@{domain}" email | "{domain}" intext:"@" ext:txt | "{domain}" intext:"@{domain}"', CAT, "global", ("osint", "email"), "medium")
D("Telefon numaralari", '"{domain}" ("telefon" | "phone" | "tel:") | intext:"+90" "{domain}"', CAT, "global", ("osint", "pii"), "low")
D("E-posta adresi listeleri", 'ext:csv | ext:xls | ext:xlsx intext:"@{domain}"', CAT, "global", ("osint", "email", "pii"), "high")
D("Hedef domain geçen dosyalar", 'intext:"{domain}" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx) -site:{domain}', CAT, "global", ("osint", "docs"), "low")
D("Sirket ve mali bilgiler", '"{name}" ("vergi" | "ticaret sicil" | "annual report" | "financial statement" | "yatirimci") (ext:pdf | ext:xls | ext:doc)', CAT, "global", ("osint", "finance"), "low")
D("Is ilanlari ve teknoloji yigini", '"{name}" (site:kariyer.net | site:linkedin.com/jobs | site:indeed.com | site:glassdoor.com)', CAT, "global", ("osint",), "low")
D("Sizdirilmis veri ve breach ifadeleri", '"{domain}" ("breach" | "leak" | "leaked" | "sizinti" | "dump" | "combolist")', CAT, "global", ("osint", "breach", "creds"), "medium")
D("Sosyal medya ve kullanici adi aramasi", '"{name}" ("instagram" | "twitter" | "github" | "linkedin") -site:{domain}', CAT, "global", ("osint", "social"), "low")
D("Hedefin mobil uygulamalari", 'site:play.google.com "{name}" | site:apps.apple.com "{name}"', CAT, "global", ("osint", "mobile"), "low")
D("Hedefin alt alan adlari (global)", 'site:*.{domain} -site:www.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Hedefin alt-alt alan adlari", 'site:*.*.{domain}', CAT, "global", ("osint", "subdomain"), "low")
D("Hedefin dosya sunuculari", 'site:*.{domain} (intitle:"index of" | inurl:ftp | inurl:files | inurl:download)', CAT, "global", ("osint", "listing"), "medium")

# ---------------------------------------------------------------------------
# 14) Web Zafiyet & Bug Bounty
# ---------------------------------------------------------------------------
CAT = "Web Zafiyet & Bug Bounty"
D("Acik yonlendirme (open redirect)", 'inurl:redir | inurl:url= | inurl:redirect | inurl:return | inurl:returnUrl | inurl:next= | inurl:dest= | inurl:continue=', CAT, "site", ("bugbounty", "redirect"), "medium")
D("SQL enjeksiyonuna aday parametreler", 'inurl:.php?id= | inurl:.asp?id= | inurl:.jsp?id= | inurl:?id= | inurl:?cat= | inurl:?product=', CAT, "site", ("bugbounty", "sqli"), "medium")
D("LFI ve dosya yolu parametreleri", 'inurl:file= | inurl:page= | inurl:path= | inurl:include= | inurl:dir= | inurl:template= | inurl:view=', CAT, "site", ("bugbounty", "lfi"), "medium")
D("Dosya yukleme uclari", 'inurl:upload | inurl:uploadfile | inurl:fileupload | inurl:upload.php | inurl:upload.aspx | intitle:"Upload"', CAT, "site", ("bugbounty", "upload"), "low")
D("Yonetim ve kurulum dosyalari", 'inurl:install | inurl:setup | inurl:upgrade | inurl:readme | inurl:license | inurl:changelog', CAT, "site", ("bugbounty", "info"), "low")
D("Yedek ve kaynak kod dosyalari (web)", 'inurl:.bak | inurl:.old | inurl:.orig | inurl:backup | inurl:copy | inurl:temp', CAT, "site", ("bugbounty", "backup"), "medium")
D("Apache Struts ve Java uclari", 'ext:action | ext:struts | ext:do | inurl:.action | inurl:struts2', CAT, "site", ("bugbounty", "java"), "medium")
D("WSDL ve SOAP servisleri", 'inurl:wsdl | inurl:asmx?wsdl | inurl:svc?wsdl | inurl:service?wsdl | ext:wsdl', CAT, "site", ("bugbounty", "api"), "low")
D("API ve gelistirici uclari", 'inurl:/api/ | inurl:/v1/ | inurl:/v2/ | inurl:apikey | inurl:api-key | inurl:token', CAT, "site", ("bugbounty", "api"), "medium")
D("Web socket ve yapilandirma uclari", 'inurl:socket.io | inurl:/ws | inurl:websocket | inurl:graphql', CAT, "site", ("bugbounty", "api"), "low")
D("CORS ve crossdomain yapilandirmasi", 'inurl:crossdomain.xml | inurl:clientaccesspolicy.xml | intext:"Access-Control-Allow-Origin"', CAT, "site", ("bugbounty", "config"), "low")
D("Robots, sitemap ve guvenlik dosyalari", 'inurl:robots.txt | inurl:sitemap.xml | inurl:.well-known/security.txt | inurl:humans.txt', CAT, "site", ("bugbounty", "info"), "low")
D("Kaynak kod ve yorum izleri", 'intext:"TODO" | intext:"FIXME" | intext:"password" (ext:js | ext:map | ext:bak | ext:txt)', CAT, "site", ("bugbounty", "source"), "low")
D("PHP info ve test dosyalari", 'inurl:phpinfo.php | inurl:test.php | inurl:info.php | inurl:debug.php | inurl:adminer.php', CAT, "site", ("bugbounty", "php"), "medium")
D("SSRF ve URL parametreleri", 'inurl:url= | inurl:uri= | inurl:link= | inurl:src= | inurl:dest= | inurl:redirect=', CAT, "site", ("bugbounty", "ssrf"), "low")
D("XSS ve yansima parametreleri", 'inurl:q= | inurl:search= | inurl:query= | inurl:s= | inurl:keyword= | inurl:message=', CAT, "site", ("bugbounty", "xss"), "low")
D("IDOR ve nesne referanslari", 'inurl:id= | inurl:user= | inurl:uid= | inurl:account= | inurl:profile= | inurl:order=', CAT, "site", ("bugbounty", "idor"), "low")
D("Dosya indirme ve rapor uclari", 'inurl:download | inurl:export | inurl:report | inurl:pdf | inurl:print', CAT, "site", ("bugbounty",), "low")
D("Zafiyetli eski bilesenler", 'inurl:wp-content/plugins | inurl:wp-content/themes | inurl:components/com_ | inurl:modules/mod_ | inurl:typo3conf', CAT, "site", ("bugbounty", "cms"), "medium")
D("Joomla ve Drupal izleri", 'inurl:index.php?option=com_ | inurl:components/com_ | inurl:sites/default/files | inurl:misc/drupal.js', CAT, "site", ("bugbounty", "cms"), "low")
D("WordPress izleri", 'inurl:wp-content | inurl:wp-includes | inurl:wp-json | inurl:xmlrpc.php | inurl:wp-config', CAT, "site", ("bugbounty", "wordpress"), "low")
D("FortiGate, Citrix ve VPN zafiyet izleri", 'intitle:"FortiGate" | intitle:"Citrix Gateway" | intitle:"Pulse Secure" | intitle:"GlobalProtect"', CAT, "global", ("bugbounty", "network"), "low", profiles=("bugbounty",))
D("Acik dizin ve dosya listeleme (web)", 'intitle:"index of" inurl:admin | intitle:"index of" inurl:backup | intitle:"index of" inurl:config', CAT, "inurl", ("bugbounty", "listing"), "medium")
D("GraphQL introspection ve API", 'inurl:graphql?query= | inurl:graphiql | inurl:playground | intext:"GraphQL"', CAT, "site", ("bugbounty", "api"), "low")
D("Mobil ve manifest dosyalari", 'inurl:assetlinks.json | inurl:apple-app-site-association | inurl:.well-known | inurl:manifest.json', CAT, "site", ("bugbounty",), "low")
D("Kritik yapilandirma sizintilari", 'ext:env | ext:ini | ext:conf | ext:cfg | ext:yml | ext:yaml | ext:json inurl:config', CAT, "site", ("bugbounty", "config"), "high", quick=True)
D("Kaynak kod haritalari ve gizli anahtar", 'inurl:main.js | inurl:app.js | inurl:bundle.js intext:"apiKey" | intext:"secret"', CAT, "site", ("bugbounty", "api", "secret"), "low")
D("Acik metrik ve izleme uclari", 'inurl:metrics | inurl:healthz | inurl:actuator/health | inurl:debug/vars | inurl:status', CAT, "site", ("bugbounty", "devops"), "low")

# ---------------------------------------------------------------------------
# 15) Ag & Altyapi Bilgisi
# ---------------------------------------------------------------------------
CAT = "Ag & Altyapi Bilgisi"
D("Hedefin sertifika ve alan adi kayitlari", 'site:crt.sh "{domain}" | site:search.censys.io "{domain}" | site:shodan.io "{domain}"', CAT, "global", ("osint", "network"), "low")
D("Hedefin IP ve altyapi izleri", 'intext:"{domain}" (intext:"nameserver" | intext:"DNS" | intext:"A record" | intext:"MX record")', CAT, "global", ("osint", "network"), "low")
D("Hedefin mX ve TXT kayitlari", '"{domain}" ("MX" | "TXT" | "SPF" | "DKIM" | "DMARC")', CAT, "global", ("osint", "email"), "low")
D("Hedefin CDN ve proxy izleri", '"{domain}" ("cloudflare" | "akamai" | "fastly" | "cloudfront" | "incaprule")', CAT, "global", ("osint", "network"), "low")
D("Hedefin calistigi teknolojiler", 'site:builtwith.com "{domain}" | site:wappalyzer.com "{domain}" | site:stackshare.io "{name}"', CAT, "global", ("osint", "tech"), "low")
D("Hedefin sizdirilmis kimlik bilgileri (dehash)", '"{domain}" ("dehashed" | "haveibeenpwned" | "leakcheck" | "snusbase" | "combolist")', CAT, "global", ("osint", "breach"), "medium")
D("Hedefin kod depolarindaki gizli anahtarlar", '"{domain}" ("api_key" | "apikey" | "secret" | "password" | "token") site:github.com', CAT, "global", ("osint", "secret", "github"), "high")
D("Hedefin konum ve iletisim bilgileri", '"{name}" ("adres" | "address" | "merkez" | "headquarters" | "contact")', CAT, "global", ("osint",), "low")
D("Hedefin sosyal medya ve haberleri", '"{name}" ("haber" | "news" | "press release" | "basin" | "duyuru")', CAT, "global", ("osint", "news"), "low")
D("Hedefin mobil uygulama ve API anahtarlari", '"{domain}" ("google-services.json" | "GoogleService-Info.plist" | "API_KEY")', CAT, "global", ("osint", "secret", "mobile"), "medium")

# ---------------------------------------------------------------------------
# 16) Modern Web & JS Sizintilari
# ---------------------------------------------------------------------------
CAT = "Modern Web & JS Sizintilari"
D("JS paketlerinde API anahtari", 'intext:"apiKey" | intext:"api_key" | intext:"API_KEY" | intext:"clientSecret" ext:js -site:github.com', CAT, "site", ("secret", "js", "api"), "high", quick=True)
D("JS paketlerinde gizli anahtar", 'intext:"secret" | intext:"token" | intext:"password" inurl:main.js | inurl:app.js | inurl:bundle.js', CAT, "site", ("secret", "js"), "high")
D("Kaynak haritalari (.map)", "ext:map inurl:static/js | inurl:assets/js | inurl:dist | inurl:js", CAT, "site", ("js", "source"), "medium", quick=True)
D("Next.js veri ve ortam izleri", 'intext:"__NEXT_DATA__" | intext:"NEXT_PUBLIC_" | inurl:_next/static', CAT, "site", ("js", "nextjs"), "medium")
D("Vite ve React ortam degiskenleri", 'intext:"VITE_" | intext:"REACT_APP_" | intext:"import.meta.env" ext:js', CAT, "site", ("js", "config"), "medium")
D("Angular ve Vue yapilandirma izleri", 'intext:"ng-version" | intext:"window.__INITIAL_STATE__" | intext:"__NUXT__" | inurl:runtime.js', CAT, "site", ("js",), "low")
D("Supabase anahtar ve URL'leri", 'intext:"supabase.co" intext:"anon" | intext:"SUPABASE_URL" | intext:"SUPABASE_ANON_KEY"', CAT, "site", ("secret", "cloud", "supabase"), "high")
D("Firebase yapilandirma sizintisi", 'intext:"firebaseConfig" | intext:"apiKey" intext:"authDomain" | intext:"projectId" intext:"storageBucket"', CAT, "site", ("secret", "cloud", "firebase"), "high")
D("GraphQL introspection ve playground", 'inurl:graphql?query= | inurl:graphiql | inurl:altair | inurl:playground | intext:"GraphQL introspection"', CAT, "site", ("api", "graphql"), "medium")
D("Acik .well-known yapilandirmalari", 'inurl:.well-known/openid-configuration | inurl:.well-known/oauth-authorization-server | inurl:.well-known/assetlinks.json | inurl:.well-known/security.txt', CAT, "site", ("api", "config"), "low")
D("Kaynak kod yorumlarinda sifre", 'intext:"// password" | intext:"// secret" | intext:"/* password" | intext:"TODO" intext:"password" ext:js', CAT, "site", ("js", "creds"), "medium")
D("Frontend yapilandirma dosyalari", 'inurl:.env.production | inurl:.env.development | inurl:.env.local | inurl:config.js | inurl:env.js', CAT, "site", ("config", "js"), "high")
D("Webpack istatistik ve manifest", 'inurl:webpack-stats.json | inurl:asset-manifest.json | inurl:manifest.json inurl:static | inurl:stats.json', CAT, "site", ("js", "info"), "low")
D("API uclari JS icinde", 'intext:"/api/v1/" | intext:"/api/v2/" | intext:"Authorization: Bearer" | intext:"X-API-Key" ext:js', CAT, "site", ("api", "js"), "medium")
D("Acik JavaScript kaynak dosyalari", 'inurl:js/config.js | inurl:js/settings.js | inurl:js/env.js | inurl:js/constants.js | inurl:js/secrets.js', CAT, "site", ("js", "secret"), "medium")
D("Service worker ve push anahtarlari", 'inurl:service-worker.js | inurl:sw.js | intext:"applicationServerKey" | intext:"firebase-messaging-sw.js"', CAT, "site", ("js",), "low")

# ---------------------------------------------------------------------------
# 17) Kimlik & Token (JWT/OAuth)
# ---------------------------------------------------------------------------
CAT = "Kimlik & Token (JWT/OAuth)"
D("JWT token ornekleri", 'intext:"eyJhbGciOi" | intext:"eyJ0eXAiOiJKV1Qi" | intext:"jsonwebtoken"', CAT, "site", ("creds", "jwt"), "high", quick=True)
D("Bearer ve Authorization basliklari", 'intext:"Authorization: Bearer " | intext:"Bearer eyJ" | intext:"access_token" intext:"refresh_token"', CAT, "site", ("creds", "token"), "high")
D("OAuth client secret dosyalari", 'intext:"client_secret" | intext:"CLIENT_SECRET" | intext:"oauth_client_secret"', CAT, "site", ("creds", "oauth"), "high")
D("OAuth geri donus ve yetki URL'leri", 'inurl:oauth/authorize | inurl:oauth2/callback | inurl:redirect_uri= | inurl:response_type=code', CAT, "site", ("oauth", "api"), "low")
D("OpenID ve JWKS anahtarlari", 'inurl:jwks.json | inurl:openid-configuration | intext:"issuer" intext:"jwks_uri"', CAT, "site", ("oauth", "config"), "medium")
D("SAML ve SSO yapilandirmalari", 'inurl:saml/metadata | inurl:sso/saml | intext:"AssertionConsumerService" | intext:"entityID"', CAT, "site", ("oauth", "sso"), "low")
D("Okta, Auth0 ve Azure AD izleri", 'site:okta.com "{name}" | site:auth0.com "{name}" | intext:"login.microsoftonline.com" intext:"tenant"', CAT, "global", ("oauth", "saas"), "low")
D("Parola sifirlama ve aktivasyon tokenlari", 'inurl:reset?token= | inurl:password/reset/ | inurl:activate?token= | inurl:invite?token=', CAT, "site", ("creds", "token"), "medium")
D("Oturum ve cerez sizintilari", 'intext:"PHPSESSID=" | intext:"JSESSIONID=" | intext:"connect.sid=" | intext:"sessionid=" ext:log | ext:txt', CAT, "site", ("creds", "session"), "high")
D("TOTP ve MFA secretlari", 'intext:"otpauth://totp/" | intext:"TOTP_SECRET" | intext:"MFA_SECRET" | intext:"two_factor_secret"', CAT, "site", ("creds", "secret"), "high")
D("Kimlik bilgileri JSON dosyalari", 'inurl:credentials.json | inurl:auth.json | inurl:tokens.json | inurl:secrets.json | inurl:accounts.json', CAT, "site", ("creds", "config"), "high")
D("LDAP ve Active Directory baglanti bilgileri", 'intext:"ldap://" | intext:"LDAP_BIND_DN" | intext:"ldap_password" | intext:"ActiveDirectory" intext:"password"', CAT, "site", ("creds",), "high")
D("Sertifika ve private key dosyalari", 'ext:pem | ext:p12 | ext:pfx | ext:key intext:"PRIVATE KEY" | intext:"BEGIN CERTIFICATE"', CAT, "site", ("creds", "secret"), "high")

# ---------------------------------------------------------------------------
# 18) Kubernetes, Docker & CI/CD
# ---------------------------------------------------------------------------
CAT = "Kubernetes, Docker & CI/CD"
D("Kubeconfig ve servis hesabi tokenlari", 'inurl:.kube/config | inurl:kubeconfig | inurl:service-account-token | intext:"kind: Secret" intext:"token:"', CAT, "site", ("k8s", "devops", "secret"), "high")
D("Kubernetes manifest ve sir dosyalari", 'inurl:k8s/secret | inurl:kubernetes/secret | inurl:helm/values.yaml | inurl:values-secret.yaml | intext:"kind: Secret"', CAT, "site", ("k8s", "config"), "medium")
D("Kubernetes dashboard ve API", 'intitle:"Kubernetes Dashboard" | inurl:api/v1/namespaces | inurl:api/v1/pods | inurl:apis/apps/v1', CAT, "site", ("k8s", "admin"), "medium")
D("Docker yapilandirma ve registry", 'inurl:.docker/config.json | inurl:docker-compose.yml | inurl:docker-compose.yaml | inurl:Dockerfile | inurl:.dockercfg', CAT, "site", ("docker", "config"), "medium")
D("Docker API ve portainer", 'inurl:2375/containers/json | inurl:2375/version | inurl:2376/version | intitle:Portainer | inurl:portainer', CAT, "site", ("docker", "admin"), "high")
D("Jenkins kimlik ve yapilandirma", 'inurl:credentials.xml | inurl:config.xml inurl:jenkins | inurl:secret.key | inurl:master.key | intitle:"Dashboard [Jenkins]"', CAT, "site", ("ci", "admin", "secret"), "high")
D("GitLab CI degiskenleri ve runner", 'inurl:.gitlab-ci.yml | inurl:config.toml inurl:gitlab-runner | inurl:.gitlab/ci | intext:"CI_JOB_TOKEN" | intext:"GITLAB_TOKEN"', CAT, "site", ("ci", "secret"), "medium")
D("GitHub Actions sir ve workflow izleri", 'inurl:.github/workflows | inurl:.github/actions | intext:"secrets." intext:"GITHUB_TOKEN" | intext:"ACTIONS_RUNNER_DEBUG"', CAT, "site", ("ci", "github"), "low")
D("npm, PyPI ve registry tokenlari", 'inurl:.npmrc | inurl:.pypirc | inurl:pip.conf | intext:"_authToken" | intext:"//registry.npmjs.org/:_authToken"', CAT, "site", ("secret", "creds", "ci"), "high")
D("Ansible ve Terraform sir dosyalari", 'inurl:ansible.cfg | inurl:inventory.ini | inurl:vault.yml | inurl:.vault_pass | ext:tfvars | ext:tfstate', CAT, "site", ("ci", "secret", "cloud"), "high")
D("ArgoCD, Rancher, Vault ve Consul", 'intitle:"Argo CD" | intitle:"Rancher" | intitle:"Vault" inurl:ui/vault | intitle:"Consul" inurl:ui/', CAT, "site", ("admin", "devops"), "medium")
D("CI/CD ortam degiskeni dosyalari", 'inurl:.env.ci | inurl:.env.staging | inurl:.env.production | inurl:.env.prod | inurl:.env.test', CAT, "site", ("ci", "config", "secret"), "high")
D("Terraform plan ve cikti dosyalari", "ext:tfplan | inurl:terraform.tfstate.backup | inurl:plan.out | inurl:terraform-show.txt", CAT, "site", ("cloud", "secret"), "high")
D("Nexus, Artifactory ve Harbor", 'intitle:"Nexus Repository Manager" | inurl:service/rest/v1/status | intitle:"JFrog" | intitle:"Harbor" inurl:harbor/projects', CAT, "site", ("devops", "admin"), "low")
D("Build ve dagitim loglari", 'inurl:build.log | inurl:deploy.log | inurl:ci.log | inurl:pipeline.log | intext:"BUILD SUCCESSFUL" ext:log', CAT, "site", ("ci", "logs"), "medium")

# ---------------------------------------------------------------------------
# 19) Bulut & SaaS (AWS/Azure/GCP)
# ---------------------------------------------------------------------------
CAT = "Bulut & SaaS (AWS/Azure/GCP)"
D("AWS presigned URL'leri", 'intext:"X-Amz-Signature" | intext:"X-Amz-Credential" | intext:"X-Amz-Security-Token" | inurl:X-Amz-Algorithm', CAT, "site", ("cloud", "aws", "secret"), "high")
D("Azure SAS tokenlari", 'intext:"sv=" intext:"sig=" intext:"blob.core.windows.net" | intext:"SharedAccessSignature" | intext:"AccountKey="', CAT, "site", ("cloud", "azure", "secret"), "high")
D("GCP servis hesabi JSON", 'intext:"service_account" intext:"private_key_id" | intext:"client_email" intext:"project_id"', CAT, "site", ("cloud", "gcp", "secret"), "high", quick=True)
D("AWS kimlik ve rol dosyalari", 'inurl:.aws/credentials | inurl:.aws/config | intext:"AWS_SESSION_TOKEN" | intext:"AWS_SECRET_ACCESS_KEY"', CAT, "site", ("cloud", "aws", "creds"), "critical")
D("Azure ve Microsoft 365 yapilandirma", 'inurl:azuredeploy.parameters.json | intext:"AZURE_CLIENT_SECRET" | intext:"azure_storage_connectionstring" | intext:"DefaultEndpointsProtocol=https"', CAT, "site", ("cloud", "azure", "config"), "high")
D("GCP ve Firebase proje yapilandirmasi", 'inurl:app.yaml | inurl:firebase.json | inurl:.firebaserc | intext:"firebaseio.com" | intext:"storage.googleapis.com"', CAT, "site", ("cloud", "gcp", "config"), "medium")
D("Cloudflare, R2 ve MinIO anahtarlari", 'intext:"R2_ACCESS_KEY_ID" | intext:"MINIO_ROOT_PASSWORD" | intext:"CLOUDFLARE_API_TOKEN" | intext:"CF_ACCOUNT_ID"', CAT, "site", ("cloud", "secret"), "high")
D("SaaS API anahtarlari (Stripe, Twilio, SendGrid)", 'intext:"sk_live_" | intext:"rk_live_" | intext:"SG." intext:"sendgrid" | intext:"AC" intext:"twilio"', CAT, "site", ("secret", "saas", "api"), "critical")
D("Bulut depolama paylasim linkleri", 'site:drive.google.com "{domain}" | site:docs.google.com "{domain}" | site:dropbox.com "{domain}" | site:onedrive.live.com "{domain}"', CAT, "global", ("cloud", "osint", "saas"), "medium")
D("Acik bulut bucket listeleri (AWS)", 'intitle:"<ListBucketResult" | intext:"<ListBucketResult" intext:"s3.amazonaws.com" | inurl:s3.amazonaws.com intext:"<Contents>"', CAT, "global", ("cloud", "aws", "bucket"), "high")
D("Acik bulut bucket listeleri (GCP/Azure)", 'intitle:"<ListBucketResult" intext:"storage.googleapis.com" | intext:"<EnumerationResults" intext:"blob.core.windows.net"', CAT, "global", ("cloud", "gcp", "azure", "bucket"), "medium")
D("SaaS token ve webhook URL'leri", 'intext:"hooks.slack.com/services/" | intext:"discord.com/api/webhooks/" | intext:"xoxb-" | intext:"glpat-"', CAT, "site", ("secret", "saas"), "critical")
D("Vercel, Netlify ve Heroku yapilandirma", 'inurl:.vercel/project.json | inurl:netlify.toml | inurl:vercel.json | inurl:app.json inurl:heroku | intext:"VERCEL_TOKEN"', CAT, "site", ("cloud", "config"), "medium")

# ---------------------------------------------------------------------------
# 20) Mobil & API Yuzeyi
# ---------------------------------------------------------------------------
CAT = "Mobil & API Yuzeyi"
D("Google servis hesabi dosyalari (mobil)", "inurl:google-services.json | inurl:GoogleService-Info.plist | intext:\"gcm_defaultSenderId\" | intext:\"GOOGLE_APP_ID\"", CAT, "site", ("mobile", "secret", "config"), "high", quick=True)
D("Mobil uygulama paketleri", "ext:apk | ext:ipa | ext:aab | ext:xapk | ext:mobileprovision | ext:keystore", CAT, "site", ("mobile",), "medium")
D("Mobil derleme ve yapilandirma izleri", 'inurl:AndroidManifest.xml | inurl:build.gradle | inurl:Info.plist | inurl:strings.xml inurl:values', CAT, "site", ("mobile", "source"), "low")
D("Universal link ve uygulama dogrulama", 'inurl:.well-known/assetlinks.json | inurl:apple-app-site-association | intext:"applinks" intext:"apps"', CAT, "site", ("mobile", "config"), "low")
D("Postman ve API koleksiyonlari", 'site:postman.com "{name}" | inurl:postman_collection.json | intext:"postman" intext:"collection" ext:json', CAT, "global", ("api", "osint"), "medium")
D("Swagger, OpenAPI ve Redoc", 'inurl:swagger.json | inurl:openapi.json | inurl:api-docs | inurl:swagger-ui.html | inurl:v3/api-docs | inurl:redoc', CAT, "site", ("api", "docs"), "medium")
D("gRPC ve protobuf tanimlari", 'ext:proto | intext:"service" intext:"rpc" ext:proto | inurl:grpc.health.v1 | inurl:reflection', CAT, "site", ("api",), "low")
D("API anahtari URL parametresinde", 'inurl:?api_key= | inurl:?apikey= | inurl:?key= | inurl:&api_key= | inurl:?access_token=', CAT, "site", ("api", "secret"), "high")
D("Mobil API ve staging ortamlari", 'inurl:api.staging | inurl:api.dev | inurl:api.uat | inurl:mobile-api | inurl:/api/mobile/', CAT, "site", ("api", "mobile"), "medium")
D("GraphQL ve WebSocket uclari", 'inurl:/graphql | inurl:/graphiql | inurl:/subscriptions | inurl:wss:// | inurl:/socket.io/', CAT, "site", ("api",), "low")
D("API dokumantasyon ve test panelleri", 'intitle:"Swagger UI" | intitle:"ReDoc" | intitle:"API Playground" | intitle:"API Explorer" | inurl:api-explorer', CAT, "site", ("api", "docs", "admin"), "medium")
D("Mobil uygulama magaza ve gizlilik izleri", 'site:play.google.com "{name}" | site:apps.apple.com "{name}" | site:appfigures.com "{name}"', CAT, "global", ("mobile", "osint"), "low")

# ---------------------------------------------------------------------------
# 21) Turkce OSINT & Kamu
# ---------------------------------------------------------------------------
CAT = "Turkce OSINT & Kamu"
D("Turkce gizli ibareli belgeler", '"gizli" | "ozeldir" | "kurum icidir" | "yalnizca yetkililer" | "yetkisiz erisim" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx)', CAT, "site", ("osint", "docs", "tr"), "high")
D("Turkce sifre ve kullanici bilgileri", '"sifre" | "kullanici adi" | "parola" ext:txt | ext:csv | ext:xls | ext:xlsx | ext:log', CAT, "site", ("creds", "tr"), "high")
D("Turkce kimlik ve vergi bilgileri", '"tc kimlik" | "t.c. kimlik" | "vergi numarasi" | "vergi no" ext:pdf | ext:xls | ext:xlsx | ext:csv | ext:docx', CAT, "site", ("pii", "osint", "tr"), "high")
D("Turkce personel ve ogrenci listeleri", '"personel listesi" | "calisan listesi" | "ogrenci listesi" | "kadro listesi" ext:xls | ext:xlsx | ext:csv | ext:pdf', CAT, "site", ("pii", "osint", "tr"), "medium")
D("Turkce sozlesme, fatura ve teklifler", '("sozlesme" | "fatura" | "teklif" | "mutabakat" | "tutanak") (filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx)', CAT, "site", ("docs", "osint", "tr"), "low")
D("Turkce telefon ve e-posta listeleri", '("telefon listesi" | "eposta listesi" | "e-posta listesi" | "rehber") (ext:xls | ext:xlsx | ext:csv | ext:pdf)', CAT, "site", ("pii", "osint", "tr"), "medium")
D("Turkce kamu ve kurum belgeleri", 'site:gov.tr "{name}" | site:edu.tr "{name}" | "kamu" "ihale" "{name}" filetype:pdf', CAT, "global", ("osint", "tr", "public"), "low")
D("Turkce ihale ve satin alma", '"ihale ilani" | "satin alma" | "teknik sartname" | "idari sartname" "{name}" (filetype:pdf | filetype:doc | filetype:docx)', CAT, "global", ("osint", "tr"), "low")
D("Turkce forum ve ekşi icerikleri", 'site:eksisozluk.com "{name}" | site:forum.donanimhaber.com "{name}" | site:kizlarsoruyor.com "{name}" | site:technopat.net "{name}"', CAT, "global", ("osint", "social", "tr"), "low")
D("Turkce is ilanlari ve kariyer", 'site:kariyer.net "{name}" | site:secretcv.com "{name}" | site:isbul.net "{name}" | site:linkedin.com/jobs "{name}"', CAT, "global", ("osint", "tr"), "low")
D("Turkce haber ve basin aciklamalari", '"{name}" ("basin aciklamasi" | "haber" | "duyuru" | "aciklama") (site:hurriyet.com.tr | site:milliyet.com.tr | site:ntv.com.tr | site:aa.com.tr | site:dha.com.tr)', CAT, "global", ("osint", "news", "tr"), "low")
D("Turkce dosya paylasim ve bulut", 'site:yadi.sk "{name}" | site:drive.google.com "{name}" | site:wetransfer.com "{name}" | site:dosya.co "{name}"', CAT, "global", ("osint", "cloud", "tr"), "low")

# ---------------------------------------------------------------------------
# 22) Tedarik Zinciri & Sizinti
# ---------------------------------------------------------------------------
CAT = "Tedarik Zinciri & Sizinti"
D("Hugging Face model ve veri setleri", 'site:huggingface.co "{name}" | site:huggingface.co/datasets "{name}" | intext:"hf_" intext:"huggingface"', CAT, "global", ("osint", "ai", "source"), "low")
D("Kaggle ve veri seti paylasimlari", 'site:kaggle.com "{name}" | site:kaggle.com/datasets "{name}" | site:data.world "{name}"', CAT, "global", ("osint", "data"), "low")
D("npm, PyPI ve paket deposu izleri", 'site:npmjs.com "{name}" | site:pypi.org "{name}" | site:libraries.io "{name}" | site:npms.io "{name}"', CAT, "global", ("osint", "source", "supply"), "low")
D("Docker Hub ve konteyner imajlari", 'site:hub.docker.com "{name}" | site:quay.io "{name}" | site:gcr.io "{name}"', CAT, "global", ("osint", "supply", "cloud"), "low")
D("Postman, SwaggerHub ve API paylasimlari", 'site:postman.com "{name}" | site:swaggerhub.com "{name}" | site:rapidapi.com "{name}"', CAT, "global", ("osint", "api", "supply"), "low")
D("Replit, CodeSandbox ve online IDE izleri", 'site:replit.com "{name}" | site:codesandbox.io "{name}" | site:stackblitz.com "{name}" | site:gitpod.io "{name}"', CAT, "global", ("osint", "source"), "low")
D("Notion, Confluence ve wiki sizintilari", 'site:notion.site "{name}" | site:*.atlassian.net "{name}" | site:confluence.com "{name}" | site:readthedocs.io "{name}"', CAT, "global", ("osint", "docs"), "medium")
D("Airtable, Trello ve proje panolari", 'site:airtable.com "{name}" | site:trello.com "{name}" | site:miro.com "{name}" | site:figma.com "{name}"', CAT, "global", ("osint", "saas"), "medium")
D("Sizdirilmis veri ve breach ifadeleri", '"{domain}" ("breach" | "leak" | "leaked" | "sizinti" | "dump" | "combolist" | "database dump")', CAT, "global", ("osint", "breach", "creds"), "medium")
D("Mobil uygulama ve API anahtari sizintilari", '"{name}" ("google-services.json" | "GoogleService-Info.plist" | "api_key" | "apikey") -site:{domain}', CAT, "global", ("osint", "secret", "mobile"), "medium")
D("Kod paylasim ve paste siteleri (genis)", 'site:pastebin.com "{domain}" | site:paste.ee "{domain}" | site:rentry.co "{domain}" | site:controlc.com "{domain}" | site:justpaste.it "{domain}" | site:ideone.com "{domain}" | site:dpaste.org "{domain}"', CAT, "global", ("osint", "source", "paste"), "medium")
D("Sosyal medya ve topluluk izleri", '("{name}" OR "{domain}") (site:reddit.com | site:news.ycombinator.com | site:quora.com | site:medium.com | site:dev.to | site:producthunt.com)', CAT, "global", ("osint", "social"), "low")
D("Zafiyet ve CVE atiflari", '"{name}" ("CVE-" | "vulnerability" | "zafiyet" | "exploit") (site:github.com | site:exploit-db.com | site:nvd.nist.gov)', CAT, "global", ("osint", "bugbounty", "vuln"), "low")

# ---------------------------------------------------------------------------
# 23) Dosya & Meta Sizintilari
# ---------------------------------------------------------------------------
CAT = "Dosya & Meta Sizintilari"
D("macOS .DS_Store dosyalari", "inurl:.DS_Store | ext:DS_Store", CAT, "site", ("meta", "listing"), "medium")
D("Windows Thumbs.db ve desktop.ini", "inurl:Thumbs.db | inurl:desktop.ini | ext:db inurl:Thumbs", CAT, "site", ("meta",), "low")
D("IDE ve editor yapilandirmalari", "inurl:.idea/workspace.xml | inurl:.vscode/settings.json | inurl:.project | inurl:.classpath | inurl:.sublime-project", CAT, "site", ("config", "source"), "medium")
D("Paket yoneticisi kilit dosyalari", "inurl:composer.lock | inurl:package-lock.json | inurl:yarn.lock | inurl:pnpm-lock.yaml | inurl:poetry.lock | inurl:Pipfile.lock", CAT, "site", ("source", "info"), "low")
D("Git ve surum kontrol artiklari", 'inurl:.gitignore | inurl:.gitattributes | inurl:.gitmodules | inurl:.git/logs/HEAD | inurl:.git/packed-refs', CAT, "site", ("git", "source"), "medium")
D("Yedek ve gecici dosya uzantilari (genis)", "ext:swp | ext:swo | ext:tmp | ext:temp | ext:bak | ext:old | ext:orig | ext:save | ext:backup | ext:~", CAT, "site", ("backup",), "medium")
D("Dosya ve klasor listeleme izleri", 'intitle:"index of" inurl:uploads | intitle:"index of" inurl:files | intitle:"index of" inurl:download | intitle:"index of" inurl:assets', CAT, "inurl", ("listing",), "medium")
D("Kaynak kod ve derlenmis dosyalar", "ext:jsp.bak | ext:php.bak | ext:asp.bak | ext:aspx.bak | ext:java | ext:class | ext:pyc", CAT, "site", ("source", "backup"), "low")
D("Sikistirilmis kaynak ve yedek arsivleri", 'ext:tar | ext:tar.gz | ext:tgz | ext:zip | ext:rar | ext:7z inurl:backup | inurl:src | inurl:source | inurl:release', CAT, "site", ("backup", "source"), "medium")
D("Dosya meta ve yapilandirma artıklari", "ext:lock | ext:sum | ext:mod | ext:log | ext:cache | ext:pid | ext:sock", CAT, "site", ("meta", "info"), "low")
D("Acik dizin listeleme (uzantili)", 'intitle:"index of" (ext:pdf | ext:doc | ext:docx | ext:xls | ext:xlsx | ext:zip | ext:sql | ext:log)', CAT, "site", ("listing", "docs"), "medium")
D("Gizli dosya ve nokta dosyalari", 'inurl:".env" | inurl:".git" | inurl:".svn" | inurl:".hg" | inurl:".DS_Store" | inurl:".htpasswd" | inurl:".htaccess"', CAT, "site", ("config", "meta", "secret"), "high")

# Kisa bir kategori esleme tablosu (profil turetimi icin)
CATEGORY_PROFILE_HINTS = {
    "Dizin Listeleme": ("exposed", "bugbounty"),
    "Yedek & Eski Dosyalar": ("exposed", "bugbounty"),
    "Yapilandirma & Sirlar": ("exposed", "creds", "bugbounty"),
    "Kimlik Bilgileri": ("creds", "exposed"),
    "Veritabani & Loglar": ("exposed", "bugbounty"),
    "Dokumanlar": ("exposed", "osint"),
    "Giris & Yonetim Panelleri": ("admin", "bugbounty"),
    "Web Sunucu & Hata Mesajlari": ("bugbounty", "exposed"),
    "Cihazlar & IoT": ("admin", "osint"),
    "Bulut & Depolama": ("exposed", "osint", "bugbounty"),
    "DevOps & Altyapi": ("admin", "bugbounty", "exposed", "devops"),
    "Kaynak Kod & Sizinti": ("osint", "exposed"),
    "OSINT & Sosyal": ("osint",),
    "Web Zafiyet & Bug Bounty": ("bugbounty",),
    "Ag & Altyapi Bilgisi": ("osint",),
    "Modern Web & JS Sizintilari": ("bugbounty", "exposed", "osint"),
    "Kimlik & Token (JWT/OAuth)": ("creds", "exposed", "bugbounty"),
    "Kubernetes, Docker & CI/CD": ("admin", "exposed", "bugbounty", "devops"),
    "Bulut & SaaS (AWS/Azure/GCP)": ("exposed", "creds", "osint"),
    "Mobil & API Yuzeyi": ("bugbounty", "exposed", "osint"),
    "Turkce OSINT & Kamu": ("osint", "exposed"),
    "Tedarik Zinciri & Sizinti": ("osint", "exposed"),
    "Dosya & Meta Sizintilari": ("exposed", "bugbounty"),
}


def build_builtin_dorks() -> list[Dork]:
    dorks: list[Dork] = []
    for idx, item in enumerate(RAW, start=1):
        profiles = list(item["profiles"])
        for hint in CATEGORY_PROFILE_HINTS.get(item["category"], ()):
            if hint not in profiles:
                profiles.append(hint)
        if "full" not in profiles:
            profiles.append("full")
        dorks.append(Dork(
            id=f"DH-{idx:03d}",
            title=item["title"],
            query=item["query"],
            category=item["category"],
            mode=item["mode"],
            tags=item["tags"],
            severity=item["severity"],
            profiles=profiles,
            source="builtin",
            description=item["description"],
        ))
    return dorks
