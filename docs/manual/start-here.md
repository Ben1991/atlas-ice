# Start here

What ATLAS//ICE does, what the pages mean and what you have to do, in plain English.

[← README](../../README.md) · **next:** [Jack in](install.md)

[In one minute](#in-one-minute) · [What do I have to do?](#what-do-i-have-to-do) · [The pages](#the-pages) · [The words](#the-words)

## In one minute

Every server on the internet is attacked all day by programs that try passwords and look for open doors. ATLAS//ICE puts fake doors next to your real ones: a fake SSH login, a fake Linux server, fake databases and so on.

You have no reason to use them and neither has anybody else, so whoever does is almost certainly an attacker. Then three things happen:

1. they lose time, because the fake services are slow on purpose;
2. everything they do is written down, so you can see it;
3. whoever goes far enough is blocked on every port of your server.

Nothing they type or upload is ever run. The fake services do not make your server safe by themselves: keep it updated and use SSH keys, as you would without them.

## What do I have to do?

Almost nothing. Big numbers and a busy page are normal: they mean the traps are working.

| When | What to do |
|------|------------|
| Once, after installing | Put your own address in **Settings › Never ban**, so you cannot lock yourself out ([how](install.md#dont-lock-yourself-out)) |
| Now and then | Open the **Perimeter deck**, the page about your real server. Green line at the top: nothing to do |
| The Perimeter deck shows a login or a change that is not yours | Take it seriously: change your passwords and keys, and find out what happened |
| **Stolen keys** shows an alarm | Somebody tried the fake key. Your real keys are not involved |
| The feed says **Came back** | Somebody used a password that our decoys had left for an attacker. It opens nothing real: nothing to do |
| The **Machine deck** is amber or red | Read the line at the top: it names the problem, for example a full disk |
| If you feel like it | Report malware addresses from the **Lab**. It helps others, but it is optional |

Everything else is there because it is interesting, or fun.

## The pages

| Page | What it shows | Do I need it? |
|------|---------------|---------------|
| [Main deck](dashboard.md) | Attacks as they happen, and what attackers type in the fake shell | To look around |
| [Signal deck](decks.md#signal-deck) | The same attacks as charts: when, from where, on which fake service | To look around |
| [ICE City](decks.md#ice-city) | Every attacker as a building in a 3D city | For fun |
| [Machine deck](decks.md#machine-deck) | CPU, memory, disk and network of your server | When the server feels slow |
| [Perimeter deck](decks.md#perimeter-deck) | Your **real** server: logins, blocked attacks, updates, certificates | **Yes, now and then** |
| [Cover deck](decks.md#cover-deck) | Whether the fake shell gave answers that could expose it | Only if you want to improve the traps |
| [Lab](hunt.md#lab) | Malware addresses you can report, and whether they went offline | Optional |

## The words

| Word | What it means |
|------|---------------|
| **Trap**, **decoy** | A fake service. Only attackers use it |
| **Honeypot** | The general name for a system made of fake services, like this one |
| **Tarpit** | A fake SSH login that answers so slowly that bots get stuck in it |
| **Fake shell**, **AI shell** | A fake Linux server. The answers are prepared, or written by an AI |
| **Bait** | A file with fake passwords or keys, left where thieves look |
| **Canary key** | A fake key that sends you an alarm when somebody tries it |
| **Ban** | The address is blocked on every port, for 24 hours by default |
| **CrowdSec** | The free program that does the blocking. Its users share the addresses they block: that is the **Community** number |
| **Dossier** | Everything one address did here, on one page |
| **Dropper** | A command that downloads malware and runs it |
| **Family**, **crew** | Addresses that behave alike, so probably the same attacker |
| **Species** | The kind of attacker: password guesser, coin miner and so on |
| **Boss** | A real person typing in the fake shell, not a program |
| **Crack** | A wrong answer from the fake shell, one a real server would not give |
| **Bounty**, **XP**, **levels** | Points. They are a game and change nothing in your protection |
| **Flatline** | A malware server you reported went offline |
| **Black ICE** | In ICE City, the red wall. Blocked addresses are outside it |
| **The brain** | The program that collects the data, asks for the bans and shows the pages |

---

[← README](../../README.md) · **next:** [Jack in](install.md)
