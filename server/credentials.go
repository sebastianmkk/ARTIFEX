package server

import (
	"encoding/json"
	"errors"
	"github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/locale"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type credentialInputReq struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	AuthType string `json:"auth_type,omitempty"`
	Password string `json:"password,omitempty"`
	Token    string `json:"token,omitempty"`
	Cookie   string `json:"cookie,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Note     string `json:"note,omitempty"`
}

func (in credentialInputReq) taskInput() db.TaskCredentialInput {
	return db.TaskCredentialInput{
		Domain: in.Domain, Username: in.Username, AuthType: in.AuthType,
		Password: in.Password, Token: in.Token, Cookie: in.Cookie, Secret: in.Secret, Note: in.Note,
	}
}

func (in credentialInputReq) commonInput() db.CommonCredentialInput {
	return db.CommonCredentialInput{
		Domain: in.Domain, Username: in.Username, AuthType: in.AuthType,
		Password: in.Password, Token: in.Token, Cookie: in.Cookie, Secret: in.Secret, Note: in.Note,
	}
}

func taskCredentialInputs(reqs []credentialInputReq) []db.TaskCredentialInput {
	if len(reqs) == 0 {
		return nil
	}
	out := make([]db.TaskCredentialInput, 0, len(reqs))
	for _, in := range reqs {
		out = append(out, in.taskInput())
	}
	return out
}

func (s *Server) credentialVault(w http.ResponseWriter, r *http.Request) *db.CredentialVault {
	if apiKeyPrincipal(r) != nil || r.Header.Get("X-API-Key") != "" {
		writeErr(w, http.StatusForbidden, locale.Text(responseLanguage(w), "Operator session required"))
		return nil
	}
	vault := s.m.pg.CredentialVault()
	if vault == nil {
		writeErr(w, http.StatusForbidden, locale.Text(responseLanguage(w), "Credential vault is unavailable"))
		return nil
	}
	return vault
}

func writeCredentialError(w http.ResponseWriter, lang locale.Lang, err error) {
	switch {
	case errors.Is(err, db.ErrCredentialInvalid):
		writeErr(w, http.StatusBadRequest, locale.ErrorMessage(lang, err))
	case errors.Is(err, db.ErrCredentialVaultDisabled):
		writeErr(w, http.StatusForbidden, locale.Text(lang, "Credential vault is disabled"))
	case errors.Is(err, db.ErrCredentialNotFound):
		writeErr(w, http.StatusNotFound, locale.Text(lang, "Credential not found"))
	case errors.Is(err, db.ErrCredentialConflict):
		writeErr(w, http.StatusConflict, locale.Text(lang, "Credential already exists"))
	case errors.Is(err, db.ErrCredentialVaultKey), errors.Is(err, db.ErrCredentialKeyMismatch):
		writeErr(w, http.StatusInternalServerError, locale.Text(lang, "Credential vault key error"))
	default:
		writeError(w, http.StatusInternalServerError, err)
	}
}

func (s *Server) taskCredentialList(w http.ResponseWriter, r *http.Request) {
	vault := s.credentialVault(w, r)
	if vault == nil {
		return
	}
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, locale.Text(responseLanguage(w), "Invalid task ID"))
		return
	}
	numeric, _ := strconv.ParseInt(id, 10, 64)
	task, err := s.m.pg.GetTask(numeric)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, locale.Text(responseLanguage(w), "Task not found"))
		return
	}
	items, err := vault.ListTaskCredentialMetadata(r.Context(), numeric, r.URL.Query().Get("domain"))
	if err != nil {
		writeCredentialError(w, responseLanguage(w), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) listCommonCredentials(w http.ResponseWriter, r *http.Request) {
	vault := s.credentialVault(w, r)
	if vault == nil {
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	result, err := vault.ListCommonCredentialMetadata(r.Context(), q.Get("domain"), q.Get("q"), page, size)
	if err != nil {
		writeCredentialError(w, responseLanguage(w), err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) upsertCommonCredential(w http.ResponseWriter, r *http.Request) {
	vault := s.credentialVault(w, r)
	if vault == nil {
		return
	}
	var req struct {
		ID *int64 `json:"id,omitempty"`
		credentialInputReq
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, locale.Text(responseLanguage(w), "Invalid credential input"))
		return
	}
	var meta *db.CredentialMetadata
	var err error
	if req.ID != nil {
		if *req.ID <= 0 {
			writeErr(w, http.StatusBadRequest, locale.Text(responseLanguage(w), "Invalid credential ID"))
			return
		}
		meta, err = vault.UpdateCommonCredential(r.Context(), *req.ID, req.commonInput())
	} else {
		meta, err = vault.UpsertCommonCredential(r.Context(), req.commonInput())
	}
	if err != nil {
		writeCredentialError(w, responseLanguage(w), err)
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) deleteCommonCredential(w http.ResponseWriter, r *http.Request) {
	vault := s.credentialVault(w, r)
	if vault == nil {
		return
	}
	raw := strings.TrimSpace(r.PathValue("credentialID"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, locale.Text(responseLanguage(w), "Invalid credential ID"))
		return
	}
	if err := vault.DeleteCommonCredential(r.Context(), id); err != nil {
		writeCredentialError(w, responseLanguage(w), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) importLegacyAssetCredentials(w http.ResponseWriter, r *http.Request) {
	vault := s.credentialVault(w, r)
	if vault == nil {
		return
	}
	var req struct {
		Replace bool `json:"replace"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, locale.Text(responseLanguage(w), "Invalid import options"))
			return
		}
	}
	result, err := vault.ImportLegacyAssetAuth(r.Context(), req.Replace)
	if err != nil {
		writeCredentialError(w, responseLanguage(w), err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
