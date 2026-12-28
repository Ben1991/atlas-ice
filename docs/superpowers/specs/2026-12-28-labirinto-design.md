# Il Labirinto: filo di Arianna e terzo piano — design

Data: 2026-12-28 · Stato: **approvato; parti 1 e 2 costruite** · Base: v1.41.0

## Perché

Oggi si vede bene come un attaccante entra, molto meno dove va dopo. Il Labirinto serve a due cose:

1. sapere se una password rubata da una trappola torna su un'altra, anche da un altro indirizzo;
2. dare a chi resta un posto più profondo dove andare, e far vedere all'utente dov'è.

### Cosa dicono i log (14 giorni, un solo server)

| Fatto | Indirizzi |
|---|---|
| Entrati nella shell finta | 194 |
| Arrivati su `nas-01`, online da circa una settimana | 0 |
| Hanno preso un file esca con password o chiavi | 5 |
| Hanno riusato una di quelle password | 0 |
| Hanno lanciato `ps` | 51 |
| Hanno letto la cronologia | 12 |
| Hanno lanciato `w`, `who` o `last` | 14 |
| Hanno scaricato dati da Elasticsearch | 16 |
| Hanno elencato i container Docker | 16 |
| Hanno provato un login SMTP | 206 |

Due conseguenze:

- **Le password stanno dove quasi nessuno guarda.** Vanno messe in `ps`, Elasticsearch e Docker, non solo nei file.
- **Un palazzo di dieci piani sarebbe vuoto.** Se ne aggiunge uno solo; gli altri aspettano che qualcuno salga.

I numeri della tabella si sovrappongono (lo stesso indirizzo può stare in più righe), e molti `ps` sono filtrati con `grep`: chi vedrà davvero la password sarà meno di 51.

## Obiettivi e non obiettivi

**Obiettivi**
- Ogni visitatore trova password finte solo sue; se tornano, si sa da chi e da dove.
- Un terzo piano, `vault-01`, con un caveau che non si apre mai del tutto.
- La torre di ICE City mostra chi è a quale piano, solo nella pagina privata.

**Non obiettivi**
- Altri piani, altre aziende finte, colleghi finti che scrivono all'intruso.
- Rallentare i comandi (idea già scartata).
- Unire da soli due attaccanti in una famiglia perché condividono una password.

## Approcci

| Approccio | Pro | Contro |
|---|---|---|
| A. Palazzo intero | Il più scenografico | Tanto lavoro per un pubblico che oggi non c'è |
| B. Solo il filo | Vale per i bot, costa poco | Niente da esplorare per chi resta |
| **C. Filo, più un piano che può crescere** (scelto) | Misura prima di costruire il resto | Due parti da coordinare |

## Parte 1: il filo

### La password personale

- L'installer crea `BAIT_SEED`, un segreto casuale in `secrets.env`, che shell, esche e brain leggono già.
- La password si calcola da `BAIT_SEED`, dall'indirizzo del visitatore (per IPv6, la sua rete /64) e dal posto in cui la trova. Non c'è niente da salvare: chi torna ritrova la stessa.
- Forma: due parole di cinque lettere e quattro cifre, 15 caratteri come la password di prima, così le dimensioni dei file non cambiano. L'ultima cifra dice da che posto viene. Con 256 parole le combinazioni sono 262 milioni per posto: indovinarne una per caso è trascurabile.
- Il calcolo è lo stesso file Go in shell, esche e brain, con un test che confronta le copie, come per `cloudflare.go`.
- Senza `BAIT_SEED` valgono le password di oggi e il filo resta spento.

Questo chiude anche un difetto: oggi le password dei file esca sono uguali in tutte le installazioni e scritte nel codice pubblico. Chi le conosce riconosce la trappola.

### Dove si trova e cosa apre

| Posto | Oggi | Utente | Apre |
|---|---|---|---|
| `/.env`, `wp-config.php.bak`, file FTP | password fissa | `billing` | posta (SMTP, POP3, IMAP) e FTP |
| `bank_credentials` | password fissa | `accounting` | posta |
| `/root/.my.cnf` | password fissa | `root` | `nas-01`, come oggi |
| `bitcoin.conf` | password fissa | `backup` | nodo Bitcoin finto |
| **`ps`**: riga di uno script di backup con la password tra gli argomenti | nuovo | `backup` | SSH e FTP |
| **Elasticsearch**: un documento di configurazione | nuovo | `billing` | posta e FTP |
| **Docker**: comando di un container, visibile già nell'elenco | nuovo | `billing` | posta e FTP |
| **`nas-01`**: posta di `backup` | nuovo | `ops` | `vault-01` |

- "Apre" vuol dire **al primo tentativo**, con quell'utente. È la ricompensa che porta avanti il gioco.
- Su ogni altra porta la password viene riconosciuta e registrata, ma il login va come sempre.
- In `ps` si usa uno script nostro: `mysql` e `sshpass` nascondono la password tra gli argomenti, quindi vederla lì sarebbe un indizio.

### La stessa risposta ovunque

- Nei file della shell la password vera è già dentro quando nasce la macchina del visitatore: `cat`, `grep`, `wc` e `base64` danno risultati coerenti.
- Le risposte fisse e quelle dell'AI contengono il valore di oggi, sostituito all'uscita. Così la cache dell'AI resta comune e al fornitore AI non arriva nessuna password personale.
- Se è il visitatore ad aver scritto il valore fisso nel comando, non si sostituisce niente.

### Chi torna da un altro indirizzo

Il 19 dicembre la stessa persona è entrata da tre indirizzi. Se avesse visto tre password diverse nello stesso file, ci avrebbe scoperti. Regole:

- chi entra grazie al firewall finto trova la macchina, e quindi le password, di chi l'ha autorizzato;
- chi entra con una password piantata da un altro eredita le sue;
- chi entra con una password del filo eredita quelle del visitatore a cui era stata data.

**Limite che resta:** chi legge lo stesso file da due indirizzi senza nessuno di questi legami vede due password diverse. Lo si accetta; nel Cover deck non compare da solo, quindi va tenuto a mente leggendo le visite interrotte.

### Riconoscerla

- Il brain calcola le password dei 5.000 visitatori più recenti e le confronta con ogni login, prima che il testo venga accorciato.
- Dopo il riconoscimento la password viene coperta (`********`): nessun file, pagina o segnalazione la contiene.
- Ogni ritorno va in `thread.json`: chi l'ha presa, dove, quando (se si sa), chi l'ha usata, su quale porta, e se è entrato. Massimo 500 righe, 180 giorni.
- Indirizzi autorizzati e del server stesso sono esclusi.
- Nessun ban in più: valgono le regole di oggi.
- Un ritorno da un altro indirizzo è **un indizio, non una prova**: le liste rubate si rivendono. Il testo in pagina lo dice, e le famiglie non cambiano.

## Parte 2: il terzo piano

### Le scale

Chi scrive a mano parte da `w`, `last` e dalla cronologia. Gli indizi vanno lì:

- `w` mostrerà `admin` collegato con `ssh backup@10.20.0.12` in esecuzione: è l'indizio nuovo, nel punto che guardano per primo;
- `last` mostra già accessi di `backup` da `10.20.0.12`, e la cronologia un `rsync` verso la stessa macchina. Accanto si aggiunge `ssh backup@10.20.0.12`;
- su `nas-01` la cronologia contiene già `ssh ops@10.20.0.21`, e la nuova posta di `backup` contiene la password.

### `vault-01`

- `ssh ops@10.20.0.21` oggi rifiuta sempre. Con la password giusta entra, da `backup-office` e da `nas-01`. Senza, resta tutto com'è.
- Macchina Debian minima con profilo proprio, come `nas-01`: **senza AI**, un comando non previsto risponde `command not found`.
- Contiene un caveau di segreti sigillato, che si apre con 3 chiavi su 5. Le chiavi che si possono trovare sono **due**: una su `nas-01`, una su `vault-01`.

```text
ops@vault-01:~$ vault status
Sealed            true
Total Shares      5
Threshold         3
Unseal Progress   2/3
```

- La terza chiave non esiste, e nessun testo promette dove sia. Una chiave sbagliata riceve l'errore normale.
- Il ban a sessione aperta resta sospeso fino a 200 comandi, come su `nas-01`.

### La torre in ICE City (solo privata)

Toccando la torre, si apre:

```text
 ?   chiuso     nessuno ci è mai arrivato
 3   vault-01   1 adesso · 1 in 7 giorni
 2   nas-01     0 adesso · 2 in 7 giorni
 1   office     3 adesso · 94 in 7 giorni
```

- Ogni piano si accende se c'è qualcuno; toccandolo si apre l'elenco con i dossier.
- Una riga spiega cosa si guarda: "How far attackers got inside the fake company. Nothing to do here."
- **La pagina pubblica non cambia** e i suoi dati non contengono né piani né fili.

### Dossier, feed e obiettivi

- Dossier di chi ha preso la password: "Its password came back on mail, 3 days later, from …". In quello di chi l'ha usata: "Used a password given to …".
- Il feed privato segnala il ritorno e l'arrivo su `vault-01`.
- Due achievement: *Ariadne* (una password torna) e *Third floor* (qualcuno arriva su `vault-01`).
- Testi in inglese semplice, come dalla v1.41.0.

## Limiti fissi

- **Nessuna connessione in uscita.** `ssh` tra le macchine finte resta testo generato.
- Le password finte non aprono niente di vero: nessuna è usata da Plesk, SSH vero o dashboard.
- `BAIT_SEED` non compare mai in pagine, report, log o briefing.
- Una password del filo non compare mai nella pagina pubblica, nel "wall of shame" pubblico o nelle segnalazioni: direbbe a chi legge che le password sono tracciate.
- Tutti i nomi sono inventati, con email solo su `example.com/.net/.org`.

## Quando costruire il quarto piano

Quattro settimane dopo la pubblicazione si guardano tre numeri:

| Numero | Oggi | Per andare avanti |
|---|---|---|
| Indirizzi che hanno ricevuto una password personale | 5 in 14 giorni | almeno 20 |
| Password tornate | 0 | almeno 1 |
| Arrivati al piano 2 o 3 | 0 | almeno 1 |

Se non è salito nessuno, il palazzo resta di tre piani. Se dopo otto settimane non è tornata nessuna password, si lascia il filo com'è e non ci si costruisce altro: sarà una risposta anche quella.

## Verifica

- **Calcolo:** stesso risultato nelle tre copie; indirizzi, posti e segreti diversi danno password diverse; due IPv6 della stessa /64 danno la stessa.
- **Coerenza:** `cat`, `grep`, `base64`, risposta fissa e risposta AI mostrano la stessa password; nessuna uscita contiene più quella vecchia.
- **Eredità:** i tre casi di "Chi torna da un altro indirizzo".
- **Porte:** la password giusta apre al primo colpo solo dove dice la tabella.
- **Ritorno:** presa da un indirizzo e usata da un altro, compare nei due dossier e una sola volta nel feed.
- **Caveau:** con le due chiavi si ferma a 2/3, con qualunque terza chiave resta chiuso.
- **Isolamento:** il test esistente fallisce se `ssh` apre una connessione o avvia un processo.
- **Privacy:** nessun piano, filo, password del filo o indirizzo nelle risposte pubbliche.
- **Prova dal vivo:** in locale, con indirizzi RFC 5737; mai aprendo le trappole dal server.

## Consegna

1. **Il filo:** password personali, nuovi posti, riconoscimento, dossier. Utile anche da solo.
2. **Il terzo piano:** `vault-01`, scale, torre in ICE City.

Una pull request e una versione per ciascuna, così la prima comincia subito a raccogliere dati.
