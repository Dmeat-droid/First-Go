package main

import (
	"html/template"
	"log"
	"net/http"
)

var tpl = template.Must(
	template.New("").Funcs(template.FuncMap{
		"inc": func(i int) int { return i + 1 },
	}).ParseGlob("templates/*.html"))

func main() {
	connectDB()
	defer db.Close()

	mux := http.NewServeMux()

	//  Public pages
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", logoutHandler)

	// Logged in users only
	mux.HandleFunc("GET /{$}", requireLogin(indexHandler))
	mux.HandleFunc("/create", requireLogin(createHandler))
	mux.HandleFunc("/edit", requireLogin(editHandler))
	mux.HandleFunc("/delete", requireLogin(deleteHandler))

	log.Println("Server running at http://localhost:8080")
	log.Fatal(http.ListenAndServe(":8080", mux))

	mux.HandleFunc("/unsafe-delete", func(w http.ResponseWriter, r *http.Request){
		id := r.URL.Query().Get("id")
		db.Exec("DELETE FROM students WHERE id=" + id)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}