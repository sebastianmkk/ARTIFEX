"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AUTH_TYPE_OPTIONS, type CredentialRowDraft, emptyCredentialRow } from "@/lib/credential-vault";

export function TaskCredentialRowsEditor({
  rows,
  errors,
  onChange,
}: {
  rows: CredentialRowDraft[];
  errors: Record<number, Record<string, string>>;
  onChange: (rows: CredentialRowDraft[]) => void;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();
  void swLocale;

  function updateRow(index: number, patch: Partial<CredentialRowDraft>) {
    onChange(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  }

  function removeRow(index: number) {
    const next = rows.filter((_, i) => i !== index);
    onChange(next.length > 0 ? next : [emptyCredentialRow()]);
  }

  return (
    <div className="grid gap-3" data-testid="task-credential-rows">
      <div>
        <Label className="text-sm">{swt("interface.m2929")}</Label>
        <p className="text-muted-foreground mt-1 text-xs">{swt("interface.m2930")}</p>
      </div>
      {rows.map((row, index) => {
        const rowErrors = errors[index] ?? {};
        return (
          <div key={index} className="grid gap-2 rounded-md border p-3" data-testid={`credential-row-${index}`}>
            <div className="grid gap-2 sm:grid-cols-3">
              <div className="grid gap-1">
                <Label htmlFor={`cred-domain-${index}`} className="text-xs">
                  {swt("interface.m2898")}
                </Label>
                <Input
                  id={`cred-domain-${index}`}
                  value={row.domain}
                  placeholder="example.test"
                  autoComplete="off"
                  onChange={(e) => updateRow(index, { domain: e.target.value })}
                />
                {rowErrors.domain && <p className="text-destructive text-xs">{swt(rowErrors.domain as "interface.m2933")}</p>}
              </div>
              <div className="grid gap-1">
                <Label htmlFor={`cred-username-${index}`} className="text-xs">
                  {swt("interface.m2899")}
                </Label>
                <Input
                  id={`cred-username-${index}`}
                  value={row.username}
                  autoComplete="off"
                  onChange={(e) => updateRow(index, { username: e.target.value })}
                />
                {rowErrors.username && <p className="text-destructive text-xs">{swt(rowErrors.username as "interface.m2934")}</p>}
              </div>
              <div className="grid gap-1">
                <Label htmlFor={`cred-auth-${index}`} className="text-xs">
                  {swt("interface.m2900")}
                </Label>
                <select
                  id={`cred-auth-${index}`}
                  className="border-input bg-background h-9 rounded-md border px-3 text-sm"
                  value={row.authType}
                  onChange={(e) => updateRow(index, { authType: e.target.value })}
                >
                  {AUTH_TYPE_OPTIONS.map((option) => (
                    <option key={option.value} value={option.value}>
                      {swt(option.labelKey)}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
              <div className="grid gap-1">
                <Label htmlFor={`cred-secret-${index}`} className="text-xs">
                  {swt("interface.m2901")}
                </Label>
                <Input
                  id={`cred-secret-${index}`}
                  type="password"
                  value={row.secret}
                  autoComplete="new-password"
                  onChange={(e) => updateRow(index, { secret: e.target.value })}
                />
                {rowErrors.secret && <p className="text-destructive text-xs">{swt(rowErrors.secret as "interface.m2955")}</p>}
              </div>
              <div className="grid gap-1">
                <Label htmlFor={`cred-note-${index}`} className="text-xs">
                  {swt("interface.m2902")}
                </Label>
                <Input
                  id={`cred-note-${index}`}
                  value={row.note}
                  autoComplete="off"
                  onChange={(e) => updateRow(index, { note: e.target.value })}
                />
                {rowErrors.note && <p className="text-destructive text-xs">{swt(rowErrors.note as "interface.m2954")}</p>}
              </div>
              <div className="flex items-end">
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-label={swt("interface.m2932")}
                  title={swt("interface.m2932")}
                  onClick={() => removeRow(index)}
                >
                  <Trash2Icon />
                </Button>
              </div>
            </div>
          </div>
        );
      })}
      <div>
        <Button type="button" variant="outline" size="sm" onClick={() => onChange([...rows, emptyCredentialRow()])}>
          <PlusIcon /> {swt("interface.m2931")}
        </Button>
      </div>
    </div>
  );
}
