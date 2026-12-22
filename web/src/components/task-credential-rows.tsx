"use client";

import { useI18n } from "@/i18n";
import * as React from "react";

import { PlusIcon, Trash2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { type CredentialRowDraft, emptyCredentialRow } from "@/lib/credential-vault";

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
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="grid gap-1">
                <Label htmlFor={`cred-key-${index}`} className="text-xs">
                  {swt("interface.m2898")}
                </Label>
                <Input
                  id={`cred-key-${index}`}
                  value={row.key}
                  placeholder="admin_password"
                  autoComplete="off"
                  onChange={(e) => updateRow(index, { key: e.target.value })}
                />
                {rowErrors.key && <p className="text-destructive text-xs">{swt(rowErrors.key as "interface.m2933")}</p>}
              </div>
              <div className="grid gap-1">
                <Label htmlFor={`cred-value-${index}`} className="text-xs">
                  {swt("interface.m2901")}
                </Label>
                <Input
                  id={`cred-value-${index}`}
                  type="password"
                  value={row.value}
                  autoComplete="new-password"
                  onChange={(e) => updateRow(index, { value: e.target.value })}
                />
                {rowErrors.value && <p className="text-destructive text-xs">{swt(rowErrors.value as "interface.m2955")}</p>}
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-[1fr_auto]">
              <div className="grid gap-1">
                <Label htmlFor={`cred-description-${index}`} className="text-xs">
                  {swt("interface.m2902")}
                </Label>
                <Input
                  id={`cred-description-${index}`}
                  value={row.description}
                  autoComplete="off"
                  onChange={(e) => updateRow(index, { description: e.target.value })}
                />
                {rowErrors.description && (
                  <p className="text-destructive text-xs">{swt(rowErrors.description as "interface.m2954")}</p>
                )}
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
