// Linear de la casa — servicio de persistencia durable (Federación + Muses)
// Solo biblioteca estándar de Go: un binario, sin dependencias, portable.
// Datos en JSON atómico + respaldo rotado + auditoría con huella encadenada.
// Sin datos personales de caficultores: solo códigos y agregados (escaneo al guardar).
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Task struct {
	ID          string `json:"id"`
	Board       string `json:"board"` // federacion | muses
	Code        string `json:"code"`
	Title       string `json:"title"`
	Status      string `json:"status"` // triage|preparacion|en_curso|bloqueada|terminada|descartada
	Owner       string `json:"owner"`
	Priority    string `json:"priority"`
	Territory   string `json:"territory"` // código de nodo, nunca nombre de caficultor
	BlockCode   string `json:"block_code,omitempty"` // B-DEC|B-CLAVE|B-DATO|B-TERCERO|B-SERVIDOR
	BlockBy     string `json:"block_by,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Producer    string `json:"producer,omitempty"`
	Verifier    string `json:"verifier,omitempty"`
	ProgressX   int    `json:"progress_x"`
	ProgressY   int    `json:"progress_y"`
	UpdatedAt   string `json:"updated_at"`
	UpdatedBy   string `json:"updated_by"`
}
type Audit struct {
	At string `json:"at"`; Who string `json:"who"`; What string `json:"what"`
	Prev string `json:"prev"`; Hash string `json:"hash"`
}
type Store struct {
	Tasks []Task  `json:"tasks"`
	Audit []Audit `json:"audit"`
}
type User struct{ Name, Role, TokenHash string } // rol: dueno|extensionista|productor|verificador|lector

var (
	mu sync.Mutex
	store Store
	dataPath string
	users []User
	secretRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password|clave|BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})`)
	docRe = regexp.MustCompile(`\b\d{8,10}\b`) // posible documento: se rechaza en territorio/título federación
	rateMu sync.Mutex
	rate = map[string][]time.Time{}
)

func hash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func now() string { return time.Now().UTC().Format(time.RFC3339) }

func load() {
	b, err := os.ReadFile(dataPath)
	if err == nil { _ = json.Unmarshal(b, &store) }
	if store.Tasks == nil { store.Tasks = []Task{} }
	if store.Audit == nil { store.Audit = []Audit{} }
}
func saveLocked() error {
	b, _ := json.MarshalIndent(store, "", "  ")
	tmp := dataPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil { return err }
	if err := os.Rename(tmp, dataPath); err != nil { return err }
	// respaldo rotado diario (conserva 14)
	bak := filepath.Join(filepath.Dir(dataPath), "respaldo-"+time.Now().UTC().Format("2006-01-02")+".json")
	_ = os.WriteFile(bak, b, 0600)
	entries, _ := filepath.Glob(filepath.Join(filepath.Dir(dataPath), "respaldo-*.json"))
	sort.Strings(entries)
	for len(entries) > 14 { _ = os.Remove(entries[0]); entries = entries[1:] }
	return nil
}
func auditLocked(who, what string) {
	prev := "GENESIS"
	if n := len(store.Audit); n > 0 { prev = store.Audit[n-1].Hash }
	a := Audit{At: now(), Who: who, What: what, Prev: prev}
	a.Hash = hash(prev + "|" + a.At + "|" + who + "|" + what)
	store.Audit = append(store.Audit, a)
}
func auth(r *http.Request) (User, bool) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" { if c, err := r.Cookie("linear_sesion"); err == nil { tok = c.Value } }
	if tok == "" { return User{}, false }
	h := hash(tok)
	for _, u := range users {
		if subtle.ConstantTimeCompare([]byte(h), []byte(u.TokenHash)) == 1 { return u, true }
	}
	return User{}, false
}
func rateOK(ip string) bool {
	rateMu.Lock(); defer rateMu.Unlock()
	cut := time.Now().Add(-time.Minute); var keep []time.Time
	for _, t := range rate[ip] { if t.After(cut) { keep = append(keep, t) } }
	if len(keep) >= 120 { rate[ip] = keep; return false }
	rate[ip] = append(keep, time.Now()); return true
}
func wrap(fn func(http.ResponseWriter, *http.Request, User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if !rateOK(ip) { http.Error(w, `{"error":"limite de peticiones"}`, 429); return }
		u, ok := auth(r)
		if !ok { w.Header().Set("WWW-Authenticate", "Bearer"); http.Error(w, `{"error":"sin autenticacion"}`, 401); return }
		fn(w, r, u)
	}
}
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code); _ = json.NewEncoder(w).Encode(v)
}
func canWrite(u User) bool { return u.Role != "lector" }

func main() {
	dataPath = os.Getenv("LINEAR_DATA")
	if dataPath == "" { dataPath = "/data/linear.json" }
	_ = os.MkdirAll(filepath.Dir(dataPath), 0700)
	// Usuarios: LINEAR_USERS="nombre:rol:sha256(token);..." — nunca el token en claro en disco/repo.
	for _, part := range strings.Split(os.Getenv("LINEAR_USERS"), ";") {
		f := strings.Split(strings.TrimSpace(part), ":")
		if len(f) == 3 { users = append(users, User{f[0], f[1], strings.ToLower(f[2])}) }
	}
	if len(users) == 0 { log.Fatal("LINEAR_USERS vacio: define nombre:rol:sha256(token) separados por ;") }
	load()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock(); defer mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "tasks": len(store.Tasks), "audit": len(store.Audit), "at": now()})
	})
	mux.HandleFunc("/api/tasks", wrap(func(w http.ResponseWriter, r *http.Request, u User) {
		board := r.URL.Query().Get("board")
		switch r.Method {
		case "GET":
			mu.Lock(); defer mu.Unlock()
			var out []Task
			for _, t := range store.Tasks { if board == "" || t.Board == board { out = append(out, t) } }
			if out == nil { out = []Task{} }
			writeJSON(w, 200, out)
		case "POST":
			if !canWrite(u) { http.Error(w, `{"error":"lector no escribe"}`, 403); return }
			var t Task
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&t) != nil { http.Error(w, `{"error":"json invalido"}`, 400); return }
			if t.Title == "" || (t.Board != "federacion" && t.Board != "muses") { http.Error(w, `{"error":"titulo y board federacion|muses obligatorios"}`, 400); return }
			if secretRe.MatchString(t.Title + t.Evidence + t.Territory) { http.Error(w, `{"error":"posible secreto rechazado"}`, 400); return }
			if t.Board == "federacion" && docRe.MatchString(t.Title+" "+t.Territory) { http.Error(w, `{"error":"sin documentos de caficultores: solo codigos y agregados"}`, 400); return }
			if t.Status == "terminada" {
				if t.Evidence == "" { http.Error(w, `{"error":"cerrar exige evidencia"}`, 400); return }
				if t.Verifier == "" || t.Verifier == t.Producer { http.Error(w, `{"error":"verificador distinto del productor obligatorio"}`, 400); return }
				if t.BlockCode != "" { http.Error(w, `{"error":"bloqueo abierto impide cerrar"}`, 400); return }
			}
			mu.Lock(); defer mu.Unlock()
			if t.ID == "" { b := make([]byte, 8); _, _ = rand.Read(b); t.ID = hex.EncodeToString(b) }
			t.UpdatedAt, t.UpdatedBy = now(), u.Name
			found := false
			for i := range store.Tasks { if store.Tasks[i].ID == t.ID { store.Tasks[i] = t; found = true } }
			if !found { store.Tasks = append(store.Tasks, t) }
			auditLocked(u.Name, "guardar "+t.Board+"/"+t.Code+" "+t.Status)
			if err := saveLocked(); err != nil { http.Error(w, `{"error":"no se pudo guardar"}`, 500); return }
			writeJSON(w, 200, t)
		default:
			http.Error(w, `{"error":"metodo no permitido"}`, 405)
		}
	}))
	mux.HandleFunc("/api/export", wrap(func(w http.ResponseWriter, r *http.Request, u User) {
		if u.Role != "dueno" { http.Error(w, `{"error":"exportar solo dueno"}`, 403); return }
		mu.Lock(); defer mu.Unlock(); writeJSON(w, 200, store)
	}))
	mux.HandleFunc("/api/audit/verify", wrap(func(w http.ResponseWriter, r *http.Request, u User) {
		if u.Role == "lector" { http.Error(w, `{"error":"auditoria no visible para lector"}`, 403); return }
		mu.Lock(); defer mu.Unlock()
		prev := "GENESIS"; ok := true
		for _, a := range store.Audit {
			if a.Prev != prev || a.Hash != hash(a.Prev+"|"+a.At+"|"+a.Who+"|"+a.What) { ok = false; break }
			prev = a.Hash
		}
		writeJSON(w, 200, map[string]any{"ok": ok, "entries": len(store.Audit)})
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})
	port := os.Getenv("PORT"); if port == "" { port = "8765" }
	_ = strconv.Itoa // (puerto validado por ListenAndServe)
	srv := &http.Server{Addr: "127.0.0.1:" + port, Handler: mux, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second}
	log.Printf("linear-casa escuchando en 127.0.0.1:%s datos=%s usuarios=%d", port, dataPath, len(users))
	log.Fatal(srv.ListenAndServe())
}

const page = `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linear de la casa — Federación y Muses</title>
<body style="font-family:system-ui;max-width:900px;margin:auto;padding:16px">
<h1>Linear de la casa</h1><p>Persistencia durable en servidor propio. Solo códigos y agregados, sin datos personales de caficultores.</p>
<label>Token <input id="tok" type="password" style="width:60%"></label>
<select id="board"><option value="federacion">Federación Río Pijao–Morro Azul</option><option value="muses">Muses</option></select>
<button onclick="load()">Entrar / Actualizar</button><p id="msg"></p><ul id="list"></ul>
<h2>Nueva tarea</h2><input id="title" placeholder="Título" style="width:70%"><input id="code" placeholder="Código">
<button onclick="add()">Guardar</button>
<script>
const H=()=>({Authorization:'Bearer '+document.getElementById('tok').value,'Content-Type':'application/json'});
async function load(){const r=await fetch('/api/tasks?board='+board.value,{headers:H()});msg.textContent=r.ok?'Conectado, datos guardados en servidor':'Error '+r.status;
const d=r.ok?await r.json():[];list.innerHTML=d.map(t=>'<li><b>'+t.code+'</b> '+t.title+' — '+t.status+' ('+t.progress_x+'/'+t.progress_y+')</li>').join('')||'<li>Sin tareas</li>'}
async function add(){const r=await fetch('/api/tasks',{method:'POST',headers:H(),body:JSON.stringify({board:board.value,title:title.value,code:code.value,status:'triage',progress_x:0,progress_y:1})});
msg.textContent=r.ok?'Guardado en servidor':'Rechazado '+r.status;load()}
</script></html>`
