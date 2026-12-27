# ICE City: la città degli attaccanti — design breve

Data: 2026-12-27 · Branch: `feat/ice-city` · Stato: approvato in conversazione (bozza interattiva)

## Perché

L'utente vuole una pagina three.js dove ogni palazzo è un IP che ci ha attaccato e la città cresce con gli attacchi. Deve avere il tratto fine del globo (linee da un pixel, puntini, colore solo dove succede qualcosa) e al centro ATLAS//ICE come megabuilding in stile Cyberpunk 2077.

## Approcci

- **La pianta la decide il brain (scelto).** Il lotto si assegna al primo colpo e resta salvato: la città è uguale per tutti e nessuno trasloca.
- **La pianta la calcola la pagina.** Meno codice nel brain, ma basta togliere un IP per spostare tutti quelli dopo.
- **Solo gli eventi su disco, senza memoria.** Niente file nuovo, ma dopo 90 giorni i palazzi sparirebbero.

## Regole

- **Un colpo** è un evento di stadio 1 o 2. Non contano ban, segnalazioni, chiusure di sessione, IP permessi e il server stesso.
- **Altezza**: cresce col logaritmo dei colpi, così chi ne ha 3.000 domina senza nascondere gli altri.
- **Quartieri**: isolati da 4×4 lotti, uno per Paese, accanto a quelli che il Paese ha già. I 3×3 isolati centrali sono della torre.
- **Porta**: la prima trappola toccata. Dal vivo la dice la trappola; per lo storico la dicono le parole dell'evento. Un test controlla che ogni trappola abbia una porta.
- **Tipo**: la specie del bestiario, raggruppata in 8 famiglie. Si salva, perché il bestiario tiene solo 300 schede.
- **Memoria**: `city.json`, scritto ogni 5 minuti. Dopo un crash gli eventi mancanti si rileggono dal registro.
- **Limite**: 8.000 palazzi. Oltre, se ne demoliscono 400: ogni raddoppio dei colpi vale una settimana in più di vita.
- **Pubblica**: né IP né nome ricavato dall'IP, orari al minuto. Il nome di fantasia viene dal lotto. Risposta in cache per 10 secondi.

## Fuori

- Punti o classifiche legati alla città.
- Registrazione video e modalità demo senza brain.
