# Commenti ICE> nella fake shell

**Perché.** Nel README la sessione inventata ha una voce fuori campo (`ICE> it "guessed" the password. sure it did.`). È la parte più divertente e nella dashboard non esiste.

**Cosa.** Sotto un comando riconosciuto compare una riga `ICE>` nel pannello Fake shell (dal vivo e replay) e nella trascrizione del dossier. La vede solo chi guarda la dashboard: non passa mai dalla shell finta, quindi il bot non la riceve.

**Regole**
- Frasi scritte da noi e scelte da regole sul comando (`brain/quips.go`), niente AI.
- Al massimo una per comando; nella stessa visita una frase non si ripete; comando non riconosciuto, nessun commento.
- Una frase deve essere vera sempre, o avere una condizione sulla risposta (numero di core, GPU mostrate, chiave canary davvero presente nell'output).
- Il commento nasce quando arriva il comando intero e resta salvato con lui, così non cambia a ogni aggiornamento della pagina.
- Pagina pubblica: sì, tranne le frasi sulla chiave canary (chi l'ha rubata non deve saperlo).
- `ICE_COMMENTS` (default `true`) li spegne, anche dalle impostazioni.
- Il testo da copiare per una segnalazione resta senza commenti.

**Scartato.** Frasi scritte dall'AI: una chiamata per comando, testo degli attaccanti dentro il modello, frasi forse false. Commenti calcolati nella pagina: il comando lì è già tagliato a 200 caratteri (120 in pubblico).
