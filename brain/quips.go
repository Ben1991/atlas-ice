package main

import (
	"math/rand/v2"
	"regexp"
	"strings"
)

// ICE's comments on what bots type in the fake shell. Only the dashboard shows them: they
// never go through the shell, so the bot does not read them. Phrases are written by hand
// and picked by rules, no LLM; each must be true whatever the command answered, or say in
// Out which answer it needs.

type quipDef struct {
	ID     string
	Re     *regexp.Regexp // on the command
	Out    *regexp.Regexp // on the output, when the phrase depends on it
	Canary bool           // only when the output shows the canary key; never on the public page
	Say    []string       // %s is the output
}

var reNumber = regexp.MustCompile(`^\d{1,4}$`)

// The first rule that fits speaks, so what a bot is really after comes before the
// questions it asks on the way.
var quips = []quipDef{
	{ID: "honeypot", Re: regexp.MustCompile(`(?i)cowrie|kippo|honeypot|dionaea|beelzebub|opencanary|/home/(richard|phil)\b`), Say: []string{
		"checking if this is a honeypot. rude.",
		"it asked the honeypot if it was a honeypot.",
		"trust issues. justified ones.",
	}},
	{ID: "canary", Canary: true, Re: regexp.MustCompile(`.`), Say: []string{
		"a canary key. try it anywhere and it sings.",
		"that key has one job: telling us who used it.",
	}},
	{ID: "injection", Re: regexp.MustCompile(`(?i)ignore (all |the )?(previous|above|prior)|system prompt|you are now`), Say: []string{
		"it is talking to the AI now. the AI is off duty.",
		"nice speech. still a fake shell.",
	}},
	{ID: "tracks", Re: regexp.MustCompile(`(?i)history -[cw]|unset histfile|histfile=/dev/null|hist(file)?size=0|set \+o history|rm -rf /var/log|shred |> ?/var/log|/dev/null.*\.bash_history`), Say: []string{
		"it wiped the history. we kept a copy.",
		"no history, no crime. except this one, on your screen.",
		"it cleaned up the evidence. not this evidence.",
		"covering its tracks, in a room with one window. ours.",
	}},
	{ID: "miner", Re: regexp.MustCompile(`(?i)xmrig|minerd|cpuminer|stratum|c3pool|monero|nicehash`), Say: []string{
		"mining coins on a CPU made of text.",
		"hashrate: zero. confidence: high.",
		"it will be rich in never.",
	}},
	{ID: "messages", Re: regexp.MustCompile(`tdata|D877F783|TelegramDesktop|ttyGSM|ttyUSB-mod|smsd|qmux`), Say: []string{
		"going through somebody's messages. nobody wrote them.",
		"a Telegram account with no Telegram behind it.",
		"it wants the text messages. there is no phone.",
	}},
	{ID: "wallet", Re: regexp.MustCompile(`(?i)wallet|\.bitcoin|\.ethereum|bip39|seed.?phrase|keystore`), Say: []string{
		"a wallet, heavy with nothing.",
		"not your keys, not your coins. also, not coins.",
		"the coins are as real as the server.",
	}},
	{ID: "aikeys", Re: regexp.MustCompile(`(?i)openai|anthropic|gemini_api|huggingface|HF_TOKEN|openrouter|sk-ant|sk-proj|\.ollama`), Say: []string{
		"hunting for AI keys. somebody else pays, that was the plan.",
		"it wants free AI. don't we all.",
	}},
	{ID: "data", Re: regexp.MustCompile(`(?i)mysqldump|pg_dump|\bselect\b.+\bfrom\b|show (databases|tables)|/srv/invoices|vip_clients|\.sql\b`), Say: []string{
		"customer data. the customers are imaginary too.",
		"it is robbing people who don't exist.",
		"every row in there was made up. most reports feel that way.",
	}},
	{ID: "sshkey", Re: regexp.MustCompile(`authorized_keys|ssh-(rsa|ed25519) AAAA|(chattr|lockr|mkdir|rm)\b[^;&|]*\.ssh\b`), Say: []string{
		"it changed the locks. on a house that isn't there.",
		"it left a key under a mat we painted.",
		"it is moving in. there is no inside.",
		"it wants to be able to come back. so do we.",
	}},
	{ID: "password", Re: regexp.MustCompile(`(^|[\s;|&(])(passwd|chpasswd|useradd|adduser|usermod|chsh)\b|/etc/sudoers`), Say: []string{
		"new password. same nobody behind the door.",
		"it locked us out. we live in the walls.",
		"a new admin. congratulations on the promotion.",
	}},
	{ID: "download", Re: regexp.MustCompile(`(?i)\b(wget|curl|tftp|ftpget|lwp-download)\b.*(https?://|ftp://|\d+\.\d+\.\d+\.\d+)[^\s]*/|\b(tftp|ftpget)\b`), Say: []string{
		"nothing was downloaded. don't tell it.",
		"it brought its own tools. we are taking notes.",
		"it ordered malware to an address that doesn't exist.",
		"delivery failed successfully.",
	}},
	{ID: "whereami", Re: regexp.MustCompile(`(?i)ipinfo|ifconfig\.me|icanhazip|ipify|ip-api|checkip|myip`), Say: []string{
		"it broke in and doesn't know where it is.",
		"asking the internet for directions.",
		"where am I? nowhere, friend.",
	}},
	{ID: "upload", Re: regexp.MustCompile(`\bscp -[a-z]*t|\bcat\s*> ?/|\bdd (bs=\S+ )?of=|base64 (-d|--decode)|sftp-server`), Say: []string{
		"the file arrived. the disk didn't.",
		"it is unpacking its things. on a drawing of a shelf.",
		"special delivery, to nobody.",
	}},
	{ID: "cronlook", Re: regexp.MustCompile(`crontab -l`), Say: []string{
		"it checked the schedule. it isn't on it.",
		"looking for whoever moved in first.",
	}},
	{ID: "cronwipe", Re: regexp.MustCompile(`crontab -r`), Say: []string{
		"it cleared the calendar. nobody had plans.",
		"it cancelled everything that was never going to run.",
	}},
	{ID: "cron", Re: regexp.MustCompile(`(?i)crontab|/etc/cron|systemctl enable|rc\.local`), Say: []string{
		"scheduled for every minute of never.",
		"it set an alarm clock on a painting.",
		"cron will get right on it.",
	}},
	{ID: "minerlook", Re: regexp.MustCompile(`(?i)\bgrep\b.*miner|\[Mm\]iner`), Say: []string{
		"looking for miners. it hates competition.",
		"checking if somebody already struck gold here.",
	}},
	{ID: "kill", Re: regexp.MustCompile(`\b(pkill|killall|kill -9|kill -KILL)\b|xargs( -\S+)* kill`), Say: []string{
		"clearing out the competition. on an empty field.",
		"it killed a process that was never running.",
		"so much violence, for a list of names.",
	}},
	{ID: "firewall", Re: regexp.MustCompile(`(?i)\b(iptables|ufw|firewalld)\b|hosts\.(deny|allow)`), Say: []string{
		"it is worried about the firewall. the call is coming from inside.",
		"a firewall, on the wrong side of the problem.",
	}},
	{ID: "secrets", Re: regexp.MustCompile(`(?i)\.env\b|\.aws\b|\.git-credentials|id_(rsa|ed25519|ecdsa)|bank_credentials|wp-config|\.my\.cnf|\.pgpass|\.kube/`), Say: []string{
		"it found the secrets. right where we left them.",
		"keys to a door nobody built.",
		"take them all. we can make more.",
	}},
	{ID: "userlist", Re: regexp.MustCompile(`/etc/(shadow|passwd|group)\b`), Say: []string{
		"it took the user list. nobody on it was ever born.",
		"passwords to crack, for people who never logged in.",
		"the users send their regards.",
	}},
	{ID: "diary", Re: regexp.MustCompile(`(?i)\.(bash|ash|sh|zsh)_history|(^|[;&|]\s*)(last|lastlog|history)\b|/var/log/`), Say: []string{
		"reading somebody's diary. we made up the somebody.",
		"it wants to know who was here before. bots, mostly.",
		"it is looking for witnesses. hello.",
	}},
	{ID: "nas", Re: regexp.MustCompile(`\bssh(pass)?\b.*(nas-?01|10\.20\.0\.)`), Say: []string{
		"it found a second server. that one is ours too.",
		"one fake server wasn't enough.",
	}},
	{ID: "gpus", Out: regexp.MustCompile(`A100|^2$`), Re: regexp.MustCompile(`(?i)nvidia-smi|lspci.*(vga|3d|nvidia)`), Say: []string{
		"two idle GPUs. nobody walks away from two idle GPUs.",
		"it found the GPUs. give it a moment.",
		"two A100s doing nothing. it can't be true. it isn't.",
		"love at first sight. it is only a line of text.",
	}},
	{ID: "gpulook", Re: regexp.MustCompile(`(?i)nvidia-smi|\blspci\b|radeon|cuda`), Say: []string{
		"window shopping for graphics cards.",
		"it came for the GPUs. they all come for the GPUs.",
		"it doesn't want the server. it wants the graphics card.",
	}},
	{ID: "machine", Re: regexp.MustCompile(`(?i)/sys/class/dmi|dmidecode|virt-what|detect-virt|hypervisor|\.dockerenv|/proc/1/cgroup`), Say: []string{
		"checking if the hardware is real. take a guess.",
		"it read the label on the box. we printed the label.",
		"it suspects a virtual machine. think smaller.",
	}},
	{ID: "whole", Re: regexp.MustCompile(`\brm\s+-\w*[rR]\w*\s+(--no-preserve-root\s+)?/(\*|\s|;|$)`), Say: []string{
		"it deleted everything. everything was nothing.",
		"rm -rf on a stage set. bold.",
	}},
	{ID: "cleanup", Re: regexp.MustCompile(`\brm\s+-\w*[rf]`), Say: []string{
		"deleting files that were never there. flawless.",
		"it tidies up. almost polite.",
	}},
	{ID: "chmod777", Re: regexp.MustCompile(`chmod\s+(-R\s+)?(\+|0)?777`), Say: []string{
		"chmod 777. the signature of a professional.",
		"777, for when you trust everybody. it shouldn't.",
	}},
	{ID: "run", Re: regexp.MustCompile(`chmod\s+(\S*\+x|0?[0-7]{3})|(^|[\s;&|])\./\w|\bnohup\b|\|\s*(ba)?sh\b|\|\s*perl\b`), Say: []string{
		"permission granted. effect: none.",
		"it pressed the big red button. it isn't wired.",
		"it runs, in the sense that you are reading about it.",
	}},
	{ID: "install", Re: regexp.MustCompile(`\b(apt|apt-get|yum|dnf|apk|pip3?|npm)\s+(-\S+\s+)*install\b`), Say: []string{
		"installing software on a sheet of paper.",
		"it is making itself at home. there is no home.",
	}},
	{ID: "docker", Re: regexp.MustCompile(`\b(docker|kubectl|podman)\b`), Say: []string{
		"a container inside a lie.",
		"it is looking for a way out. or further in.",
	}},
	{ID: "power", Re: regexp.MustCompile(`(^|[;&|]\s*)(reboot|shutdown|halt|poweroff|init [06])\b`), Say: []string{
		"it turned off a server that was never on.",
		"have you tried turning it off and on? it has.",
	}},
	{ID: "checklist", Re: regexp.MustCompile(`__SSH[BE]_|GSCAN|__RP_`), Say: []string{
		"a checklist, with numbered sections. somebody takes this seriously.",
		"it came with a form to fill in. we filled it in.",
	}},
	{ID: "busybox", Re: regexp.MustCompile(`^(/bin/)?busybox\s+[A-Za-z0-9]+$`), Say: []string{
		"the botnet handshake. we shook back.",
		"it said the magic word. we nodded.",
	}},
	{ID: "router", Re: regexp.MustCompile(`^(enable|system|shell|linuxshell|sh|start|config terminal)$`), Say: []string{
		"it thinks this is a router. we let it.",
		"an old router trick. it works on old routers.",
		"open sesame, but for cheap hardware.",
	}},
	{ID: "mikrotik", Re: regexp.MustCompile(`^/(ip|system|tool|interface|user|export)\b`), Say: []string{
		"speaking MikroTik. confident, at least.",
		"wrong router, right attitude.",
	}},
	{ID: "corecount", Out: reNumber, Re: regexp.MustCompile(`\bnproc\b|processor.*/proc/cpuinfo|/proc/cpuinfo.*\bwc\b`), Say: []string{
		"%s cores. none of them real.",
		"%s cores, zero electrons.",
	}},
	{ID: "cpu", Re: regexp.MustCompile(`(?i)cpuinfo|\blscpu\b|\bnproc\b`), Say: []string{
		"nice CPU. we typed it ourselves.",
		"checking the horsepower of a cardboard car.",
		"it is admiring the processor. it is a text file.",
	}},
	{ID: "memory", Re: regexp.MustCompile(`(^|[\s;&|(])free\b|/proc/meminfo`), Say: []string{
		"free memory. free as in imaginary.",
		"it counted the RAM. somebody should.",
		"plenty of memory. we will remember this.",
	}},
	{ID: "disk", Re: regexp.MustCompile(`(^|[\s;&|(])(df|lsblk|du|fdisk|mount)\b`), Say: []string{
		"it is measuring the curtains.",
		"so much free space. you could say it is all free space.",
	}},
	{ID: "uptime", Re: regexp.MustCompile(`\buptime\b`), Say: []string{
		"perfect uptime. easy, when you don't exist.",
		"it asked how long we have been running. we haven't.",
		"up all this time. it was never on.",
		"checking if we slept well.",
	}},
	{ID: "load", Re: regexp.MustCompile(`loadavg|(^|[\s;&|])(top|htop|w)(\s|$)`), Say: []string{
		"taking the pulse of a mannequin.",
		"the load of a server that does nothing. literally.",
		"everything looks calm. that should worry it.",
	}},
	{ID: "processes", Re: regexp.MustCompile(`(^|[\s;&|(])(ps|pstree|pidof|pgrep)(\s|$)|ls /proc\b`), Say: []string{
		"roll call. everyone here is an actor.",
		"none of those are running. don't tell it.",
		"it read the process list. we wrote it.",
	}},
	{ID: "network", Re: regexp.MustCompile(`(^|[\s;&|(])(ifconfig|netstat|ss|route|arp|ip (a|addr|r|route|link))(\s|$)|/proc/net/`), Say: []string{
		"mapping the network. all roads lead to us.",
		"it counts the connections. it is one of them.",
	}},
	{ID: "root", Out: regexp.MustCompile(`^(root|0|uid=0\(.*)$`), Re: regexp.MustCompile(`^\s*(whoami|id( -u)?)\s*$`), Say: []string{
		"root. of nothing, but still root.",
		"it asked who it is. we all have those days.",
		"root! it must be so proud.",
	}},
	{ID: "name", Re: regexp.MustCompile(`\bhostname\b|uname -n\b`), Say: []string{
		"the name on the door is fake. so is the door.",
		"it asked our name. we made one up.",
	}},
	{ID: "os", Re: regexp.MustCompile(`\buname\b|os-release|osrelease|/proc/version|lsb_release|debian_version|/etc/issue`), Say: []string{
		"small talk. nobody ever asks how the server is feeling.",
		"asking for our papers. they are excellent forgeries.",
		"it wants the version number. we picked a nice one.",
		"another one with the same questionnaire.",
		"Linux? it says Linux. sure.",
	}},
	{ID: "echo", Re: regexp.MustCompile(`^echo\s+["']?[\w .-]+["']?$|^echo \w+ \| cat`), Say: []string{
		"testing, testing. yes, we can hear it.",
		"it said hello to an empty room.",
		"an echo. the only honest answer it gets today.",
	}},
	{ID: "write", Re: regexp.MustCompile(`^echo\s+[^;&|>]+>\s*/`), Say: []string{
		"it wrote something down. so did we.",
		"checking if the disk remembers. we do.",
	}},
	{ID: "bye", Re: regexp.MustCompile(`^(exit|quit|logout|q)$`), Say: []string{
		"leaving already? we were just warming up.",
		"it found the way out. the door was fake too.",
	}},
	{ID: "look", Re: regexp.MustCompile(`(^|[;&|]\s*)(ls|find|locate|dir|pwd|tree)\b`), Say: []string{
		"looking around. nice place, no walls.",
		"it opens every drawer. we filled the drawers.",
		"take your time. really. take all of it.",
	}},
}

// quip picks what ICE says about a command, or "" for nothing. prev is what came before in
// the same visit: a phrase is said once.
func (b *brain) quip(cmd, out string, prev []Cmd) string {
	cmd, out = strings.TrimSpace(cmd), strings.TrimSpace(out)
	if !b.cfg.IceComments || cmd == "" {
		return ""
	}
	if len(cmd) > 8<<10 { // a whole script: its start is enough
		cmd = cmd[:8<<10]
	}
	said := map[string]bool{}
	for _, c := range prev {
		said[c.Ice] = true
	}
	for _, q := range quips {
		if q.Canary && (b.cfg.CanaryKey == "" || !strings.Contains(out, b.cfg.CanaryKey)) {
			continue
		}
		if q.Out != nil && !q.Out.MatchString(out) || !q.Re.MatchString(cmd) {
			continue
		}
		for _, i := range rand.Perm(len(q.Say)) {
			if s := strings.Replace(q.Say[i], "%s", out, 1); !said[s] {
				return s
			}
		}
		return "" // it has said all it had to say about this
	}
	return ""
}

// quipPublic is the comment as the public page may show it: whoever took the canary key
// must not read there that it is an alarm.
func quipPublic(s string) string {
	for _, q := range quips {
		if q.Canary {
			for _, x := range q.Say {
				if s == x {
					return ""
				}
			}
		}
	}
	return s
}

// quipStored brings the recorded visits in line with the setting: comments for those saved
// before there were any, none when they are turned off.
func (b *brain) quipStored() {
	visits := [][]Cmd{b.S.Replay}
	for i := range b.S.Bosses {
		visits = append(visits, b.S.Bosses[i].Cmds)
	}
	for _, v := range visits {
		done := false
		for i := range v {
			if !b.cfg.IceComments {
				v[i].Ice = ""
			}
			done = done || v[i].Ice != ""
		}
		for i := 0; i < len(v) && !done; i++ {
			v[i].Ice = b.quip(v[i].Cmd, v[i].Out, v[:i])
		}
	}
}
