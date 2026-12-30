# shellcheck shell=bash
# Every text of ./aerish in English. The keys and the order of %s are those of id.sh
# (tested in deployment/local/console/test/installer-language.test.js). %% = a percent sign.
M_mark='[warn]'
M_failed='Failed:'
M_lang_unknown='AERISH_LANG is %s. Known are id and en. English is used.'
M_lang_chosen='Language: English. Dalam bahasa Indonesia: AERISH_LANG=id in .env, then ./aerish start'
M_zone_chosen='Time zone: %s, from this server. Change it with TZ in .env'

M_put_value='the value for %s must not contain a single quote or a line break'
M_env_write='.env cannot be written, its content was not changed. Check the free disk space.'
M_other_folder='Aerish WAF is already installed in %s. Run ./aerish in that folder. Do you want two installations on this server, or is this folder its replacement? Read "Two folders on one server" in README.en.md.%s'
M_other_folder_hidden=' This account may not look into that folder. If you have already moved its content here, run this once with sudo.'

M_no_docker='Docker is not installed. How to: https://docs.docker.com/engine/install/'
M_docker_silent='Docker does not answer. Start Docker, or use an account that may use Docker.'
M_no_compose='Docker Compose v2 is not installed.'
M_no_buildx='Docker Buildx 0.17 or newer is not installed. Install the package docker-buildx-plugin (from Docker) or docker-buildx (from Ubuntu or Debian), then try again.'
M_docker_there='Docker and Docker Compose are there'
M_little_memory='Only %s MB of RAM. At least 2 GB are better.'
M_little_disk='%s GB of disk space left. At least 10 GB are better.'
M_disk_free='%s GB of disk space left'

M_no_env='there is no .env yet. Run: ./aerish install'
M_env_unreadable='the account %s may not read .env in this folder. Use the account that installed it, or sudo.'
M_short_secret='CONSOLE_SECRET in .env is empty or too short (at least 32 characters).'
M_no_clickhouse_password='there is no password for ClickHouse yet. Run: ./aerish enable traffic'
M_console_open='The Console can be opened from every network. Rules of ufw do not close ports that Docker opens. Use 127.0.0.1 or the address of a VPN.'
M_not_a_number='%s in .env is not a number. It is not used, the default of the program counts.'
M_not_a_choice='%s in .env is %s. Known are: %s.'
M_no_protection='ENGINE_OVERRIDE=%s in .env: no site blocks attacks. When the emergency is over, take that line out, then ./aerish start.'
M_compose_broken='docker-compose.yml or .env cannot be read.'
M_data_folder='the data folder %s cannot be prepared.'

M_engine='version %s, sites: %s'
M_engine_bad=', sites with a problem: %s'
M_engine_refused=', the last settings were refused: %s'
M_engine_no_log=', THE SECURITY LOG CANNOT BE WRITTEN: %s'
M_engine_silent='no answer: %s'
M_engine_forced=', NO SITE BLOCKS ATTACKS: ENGINE_OVERRIDE=%s'

M_upgrade_runs='an upgrade is still running (process %s). Wait until it has finished.'
M_upgrade_was_cut='The last upgrade was cut off. The old version is used.'
M_keep_failed='The files of this version cannot be kept in %s. Going back by itself may be incomplete.'

M_checking='Checking the server'
M_env_made='The file .env was made, with a random secret key'
M_port_taken='port %s is used by another program. Stop that program, or change the port in .env.'
M_ports_free='The ports that are needed are free'
M_preparing='Preparing the programs (the first time can take some minutes)'
M_unhealthy='the services are not healthy. Their log is above. Once the cause is repaired: ./aerish restart, then ./aerish install.'
M_runs='Aerish WAF is running.'
M_console_at='  Console : %s'
M_first_login='  Sign in : user %s, one-time password %s'
M_first_login_change='            You are asked to change it when you first sign in.'
M_login='  Sign in : with your password. Forgotten, or none yet? ./aerish password'
M_from_your_computer='  From your computer: ssh -L 4000:127.0.0.1:%s %s@<server-address>, then open http://127.0.0.1:4000'

M_stays_previous='  The previous version stays in use. The new one is installed with ./aerish upgrade.'
M_no_version='the file VERSION does not hold a version number.'
M_images_damaged='images.tar.gz is damaged or was changed.'
M_wrong_processor='this package is for %s processors, but this server is %s. Get the package for %s.'
M_build_failed='The programs cannot be built. The messages of Docker are above. Check the internet and the disk space, then try again.'

M_switch_cut='The upgrade was cut off in the middle of the switch. The sites may be unreachable. Run ./aerish start to go back to the old version.'
M_upgrade_unfinished='The upgrade did not finish. The old version keeps running.'
M_old_rules_lost='The rules of the old version were not kept. If the new version fails, copy the files of the old version back into this folder.'
M_new_compose_broken='docker-compose.yml of the new version cannot be read.'
M_new_not_ready='the new version cannot be prepared.'
M_new_refuses='the engine of the new version refuses the rules or the sites. The reason is above.'
M_switching='Switching the version. The sites are unreachable for a few seconds.'
M_new_runs='The new version is running: %s'
M_new_unhealthy='The new version is not healthy. Going back to the previous one.'
M_old_runs='The previous version is running again (tag: %s, before: %s).'
M_no_old_history='The old version does not show the history of the sites yet. Nothing is lost: the next upgrade shows it again.'
M_old_does_not_run='The previous version is not running yet. Run ./aerish start. If that fails too, copy the files of the old version back into this folder, then ./aerish upgrade.'

M_nothing_here='there is no installation in this folder yet.'
M_backup_failed='the backup cannot be made.'
M_backup_unreadable='the backup cannot be read back.'
M_backup_made='Backup made: %s (%s). It holds the keys of certificates and passwords: keep it in a safe place, away from this server.'
M_restore_usage='usage: ./aerish restore backups/<date>'
M_restore_install_first='there is no installation in this folder yet. Run ./aerish install first, then try again.'
M_restore_no_console='the Console program is not on this server yet. Run ./aerish install first, then try again.'
M_restore_damaged='the backup file is damaged. Nothing was changed.'
M_restore_question='The present settings are replaced by the backup %s. The present data is kept in another folder. Go on? [type yes] '
M_restore_cancelled='cancelled, nothing was changed.'
M_env_copy='.env cannot be copied. Check the free disk space. Nothing was changed.'
M_not_running_again='Not running again yet. Run ./aerish start.'
M_restore_not_opened='the backup cannot be opened, the disk may be full. The settings from before stay in use.'
M_restore_not_running='the backup is restored, but the programs are not running yet. Their log: ./aerish logs. The settings from before are in %s'
M_restored='The backup is restored. The data from before is in %s'
M_restore_place='These stay as on this server. To use a value of the backup, write it into .env, then ./aerish start.'
M_restore_kept='%s stays %s. In the backup: %s'
M_empty='empty'

M_status_cut='An upgrade was cut off. Run ./aerish start to go back to the old version.'
M_part_unhealthy='%s is not healthy. Its log: ./aerish logs %s'
M_part_stopped='%s is not running. Run ./aerish start, its log: ./aerish logs %s'
M_status_engine='WAF engine: %s'
M_status_silent='no answer'
M_status_console='Console   : %s'
M_status_ipv6='IPv6      : on'
M_status_no_ipv6='.env asks for IPv6, but the network has none yet. Run ./aerish enable ipv6.'
M_status_metrics='Metrics   : %s'
M_status_no_metrics='.env asks for metrics, but their port is not open yet. Run ./aerish start.'
M_status_backup='Backup    : %s'
M_status_no_backup='none yet, make one with ./aerish backup'
M_status_disk='Disk      : %s used, %s GB left'

M_connect_yourself='Connect it yourself: docker network connect %s %s'
M_network_again='The network is made anew. The sites are unreachable for a few seconds.'
M_back_to_before='It did not work. Going back to the settings from before.'
M_ipv6_failed='the IPv6 setting was not changed. The messages of Docker are above.'
M_ipv6_docker='IPv6 needs Docker 27 or newer. Here: %s.'
M_unknown='unknown'
M_ipv6_bind='WAF_BIND in .env limits the addresses that are opened. Fill in WAF_BIND6 too, for example ::1 or the IPv6 address of the server.'
M_ipv6_on='IPv6 is on.'
M_ipv6_now_on='On: ipv6. Add a DNS record AAAA with the IPv6 address of this server, then open the ports 80 and 443 for IPv6 in the firewall of your provider.'
M_ipv6_off='Off: ipv6. Also delete the DNS records AAAA that point to this server.'

M_previous_in_use='the previous version is in use. Run ./aerish upgrade first.'
M_not_running='not running yet. The messages of Docker are above.'
M_no_whatsapp='the WhatsApp program (deployment/local/wa-bridge) is not part of this package. The settings were not changed.'
M_https_usage='usage: ./aerish enable https email@company.example'
M_https_on='Automatic certificates are on. Switch them on for each site in the Console.'
M_enable_usage='usage: ./aerish enable traffic%s | metrics | ipv6 | https <email>'
M_disable_usage='usage: ./aerish disable traffic | whatsapp | metrics | ipv6'
M_part_not_running='%s is not running yet. Its log: ./aerish logs. Switch it off with ./aerish disable %s, then try again later.'
M_part_left_out='%s stays off: its program is not on this server and cannot be fetched or built now. The messages of Docker are above. Everything else runs. Try again with ./aerish start, or switch it off with ./aerish disable %s.'
M_on='On: %s'
M_off='Off: %s. Its data stays in %s.'

M_metrics_port='METRICS_PORT in .env has to be a port number from 1 to 65535.'
M_metrics_short_break='The WAF engine is started again. The sites are unreachable for a few seconds.'
M_metrics_failed='the port for the numbers cannot be opened. The messages of Docker are above. The settings from before are used again.'
M_metrics_on='On: metrics. Numbers of the engine for Prometheus: %s
For a Prometheus on this server, add to prometheus.yml:
  scrape_configs:
    - job_name: aerish-waf
      static_configs: [{ targets: ["127.0.0.1:%s"] }]
This port is only for programs on this server. Do not open it to other networks: without a password it shows the names of all sites and how they are.
Alert rules and a Grafana dashboard are in deployment/monitoring.'
M_metrics_old_docker='Docker %s: computers in the same local network can reach ports of 127.0.0.1 that Docker opens, that of the Console too. From Docker 28 on they cannot.'
M_metrics_off='Off: metrics. The port for the numbers of the engine is closed.'

M_no_new_password='the password was not changed.'
M_new_password='One-time password for %s: %s'
M_all_stopped='All programs have stopped. The data and .env were not deleted:'

HELP='Aerish WAF

  ./aerish install                 install and start
  ./aerish status                  how all parts are doing
  ./aerish upgrade                 back up, install the new version, go back by itself if it fails
  ./aerish backup                  make a backup of settings and certificates
  ./aerish restore <folder>        restore a backup
  ./aerish enable https <email>    automatic certificates from Let'"'"'s Encrypt
  ./aerish enable ipv6             also take visitors over IPv6 (needs Docker 27)
  ./aerish enable traffic          traffic charts (ClickHouse, needs 1 GB more RAM)
  ./aerish enable metrics          numbers for a Prometheus on this server
  ./aerish enable whatsapp         messages over WhatsApp (unofficial, read the README)
  ./aerish disable ipv6            no more visitors over IPv6
  ./aerish disable traffic         no more traffic charts
  ./aerish disable metrics         close the port for Prometheus
  ./aerish disable whatsapp        no more messages over WhatsApp
  ./aerish password [user] [--reset-mfa]
                                   a new password for somebody who cannot sign in
  ./aerish logs [part]             log of the programs (waf, console, dashboard, clickhouse)
  ./aerish stop | start | restart
  ./aerish uninstall               stop everything, no data is deleted

Bahasa Indonesia: ./aerish help id. The language of all messages: AERISH_LANG in .env (id or en)'
