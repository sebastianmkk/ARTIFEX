"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import { KeyRoundIcon, PencilIcon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { trimCredentialWhitespace, validateCredentialRow } from "@/lib/credential-vault";
import type { CredentialMetadata } from "@/lib/types";

export default function CredentialsPage() {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();
  void swLocale;

  const [items, setItems] = React.useState<CredentialMetadata[]>([]);
  const [total, setTotal] = React.useState(0);
  const [page, setPage] = React.useState(1);
  const [search, setSearch] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const size = 20;

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<CredentialMetadata | null>(null);
  const [key, setKey] = React.useState("");
  const [value, setValue] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [deleting, setDeleting] = React.useState<CredentialMetadata | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setError("");
    api
      .commonCredentials({ page, size, q: search.trim() })
      .then((result) => {
        setItems(result.items);
        setTotal(result.total);
      })
      .catch((err) => {
        setError((err as Error).message);
        setItems([]);
        setTotal(0);
      })
      .finally(() => setLoading(false));
  }, [page, search]);

  React.useEffect(() => {
    load();
  }, [load]);

  function openCreate() {
    setEditing(null);
    setKey("");
    setValue("");
    setDescription("");
    setOpen(true);
  }

  function openEdit(row: CredentialMetadata) {
    setEditing(row);
    setKey(row.key);
    setValue("");
    setDescription(row.description ?? "");
    setOpen(true);
  }

  function resetForm() {
    setValue("");
    setEditing(null);
    setKey("");
    setDescription("");
  }

  async function save() {
    const normalized = {
      key: trimCredentialWhitespace(key),
      value,
      description,
    };
    const fieldErrors = validateCredentialRow(normalized);
    if (Object.keys(fieldErrors).length > 0) {
      toast.error(swt((fieldErrors.key || fieldErrors.value || fieldErrors.description) as "interface.m2933"));
      return;
    }
    if (!editing && !value) {
      toast.error(swt("interface.m2948"));
      return;
    }
    const payload: {
      id?: number;
      key: string;
      value?: string;
      description?: string;
    } = {
      key: normalized.key,
      description,
    };
    if (editing?.id) payload.id = editing.id;
    if (value !== "") payload.value = value;
    setSaving(true);
    try {
      await api.saveCommonCredential(payload);
      toast.success(swt("interface.m2914"));
      setOpen(false);
      resetForm();
      load();
    } catch (err) {
      toast.error(swt("common.saveFailed") + (err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function confirmDelete() {
    if (!deleting) return;
    const target = deleting;
    setDeleting(null);
    try {
      await api.deleteCommonCredential(target.id);
      toast.success(swt("interface.m2915"));
      load();
    } catch (err) {
      toast.error(swt("common.deleteFailed") + (err as Error).message);
    }
  }

  const pageCount = Math.max(1, Math.ceil(total / size));

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <KeyRoundIcon className="size-5" /> {swt("interface.m2895")}
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">{swt("interface.m2897")}</p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" onClick={openCreate}>
            <PlusIcon /> {swt("interface.m2896")}
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" /> {swt("interface.m2895")}
          </CardTitle>
          <CardDescription>{swt("interface.m2897")}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="relative max-w-sm">
            <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
            <Input
              value={search}
              placeholder={swt("interface.m2909")}
              className="pl-8"
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
            />
          </div>
          {loading ? (
            <div className="text-muted-foreground flex items-center gap-2 py-8 text-sm">
              <Spinner /> {swt("interface.m2945")}
            </div>
          ) : error ? (
            <p className="text-destructive py-6 text-sm">
              {error.toLowerCase().includes("disabled") ? swt("interface.m2913") : swt("interface.m2946") + ": " + error}
            </p>
          ) : items.length === 0 ? (
            <p className="text-muted-foreground py-6 text-sm">{swt("interface.m2908")}</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{swt("interface.m2898")}</TableHead>
                  <TableHead>{swt("interface.m2901")}</TableHead>
                  <TableHead>{swt("interface.m2902")}</TableHead>
                  <TableHead>{swt("interface.m2920")}</TableHead>
                  <TableHead>{swt("interface.m2919")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((row) => (
                  <TableRow key={row.id} data-testid={`common-credential-${row.id}`}>
                    <TableCell className="font-mono text-xs">{row.key}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{row.has_value ? swt("interface.m2910") : swt("interface.m2911")}</Badge>
                    </TableCell>
                    <TableCell className="max-w-[20rem] truncate text-xs" title={row.description}>
                      {row.description || "—"}
                    </TableCell>
                    <TableCell className="text-muted-foreground text-xs">
                      {row.updated_at ? new Date(row.updated_at).toLocaleString() : "—"}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1">
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={swt("interface.m2918")}
                          title={swt("interface.m2918")}
                          onClick={() => openEdit(row)}
                        >
                          <PencilIcon />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={swt("interface.m2917")}
                          title={swt("interface.m2917")}
                          onClick={() => setDeleting(row)}
                        >
                          <Trash2Icon />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {!loading && !error && (
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="text-muted-foreground">{total} total</span>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>
                  {swt("common.previous")}
                </Button>
                <span className="text-muted-foreground">
                  {page} / {pageCount}
                </span>
                <Button size="sm" variant="outline" disabled={page >= pageCount} onClick={() => setPage((p) => p + 1)}>
                  {swt("common.next")}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next);
          if (!next) resetForm();
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{editing ? swt("interface.m2905") : swt("interface.m2896")}</DialogTitle>
            <DialogDescription>{swt("interface.m2897")}</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid gap-1">
              <Label htmlFor="credential-key">{swt("interface.m2898")}</Label>
              <Input id="credential-key" value={key} autoComplete="off" onChange={(e) => setKey(e.target.value)} />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="credential-value">{swt("interface.m2901")}</Label>
              <Input
                id="credential-value"
                type="password"
                value={value}
                autoComplete="new-password"
                placeholder={editing ? swt("interface.m2903") : ""}
                onChange={(e) => setValue(e.target.value)}
              />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="credential-description">{swt("interface.m2902")}</Label>
              <Input
                id="credential-description"
                value={description}
                autoComplete="off"
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setOpen(false);
                resetForm();
              }}
            >
              {swt("common.cancel")}
            </Button>
            <Button onClick={() => void save()} disabled={saving}>
              {saving && <Spinner data-icon="inline-start" />}
              {swt("interface.m2904")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleting !== null} onOpenChange={(next) => !next && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{swt("interface.m2906")}</AlertDialogTitle>
            <AlertDialogDescription>{swt("interface.m2907")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{swt("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmDelete()}>{swt("interface.m2917")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
