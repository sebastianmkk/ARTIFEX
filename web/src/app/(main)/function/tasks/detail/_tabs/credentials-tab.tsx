"use client";

import { translate as swt } from "@/i18n/runtime";
import { useI18n } from "@/i18n";
import * as React from "react";

import { KeyRoundIcon } from "lucide-react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { CredentialMetadata } from "@/lib/types";

function originLabel(row: CredentialMetadata): string {
  return row.origin === "common" ? swt("interface.m2925") : swt("interface.m2926");
}

function sourceLabel(row: CredentialMetadata): string {
  return row.source === "agent" ? swt("interface.m2927") : swt("interface.m2928");
}

export function CredentialsTab({ taskId }: { taskId: string }) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();
  void swLocale;
  const [items, setItems] = React.useState<CredentialMetadata[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    api
      .taskCredentials(taskId)
      .then((result) => {
        if (active) setItems(result.items);
      })
      .catch((err) => {
        if (active) setError((err as Error).message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  let body: React.ReactNode;
  if (loading) {
    body = <p className="text-muted-foreground text-sm">{swt("interface.m2945")}</p>;
  } else if (error) {
    body = <p className="text-destructive text-sm">{swt("interface.m2946")}: {error}</p>;
  } else if (items.length === 0) {
    body = <p className="text-muted-foreground text-sm">{swt("interface.m2936")}</p>;
  } else {
    body = (
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{swt("interface.m2898")}</TableHead>
            <TableHead>{swt("interface.m2899")}</TableHead>
            <TableHead>{swt("interface.m2900")}</TableHead>
            <TableHead>{swt("interface.m2922")}</TableHead>
            <TableHead>{swt("interface.m2923")}</TableHead>
            <TableHead>{swt("interface.m2924")}</TableHead>
            <TableHead>{swt("interface.m2921")}</TableHead>
            <TableHead>{swt("interface.m2920")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.map((row) => (
            <TableRow key={`${row.id}-${row.domain}-${row.username}`} data-testid={`task-credential-${row.id}`}>
              <TableCell className="font-mono text-xs">{row.domain}</TableCell>
              <TableCell className="font-mono text-xs">{row.username}</TableCell>
              <TableCell className="text-xs">{row.auth_type}</TableCell>
              <TableCell className="text-xs">{originLabel(row)}</TableCell>
              <TableCell className="text-xs">{sourceLabel(row)}</TableCell>
              <TableCell className="text-xs">
                {row.has_secret ? swt("common.yes") : swt("common.no")}
              </TableCell>
              <TableCell className="text-muted-foreground text-xs">{row.created_at ? new Date(row.created_at).toLocaleString() : "—"}</TableCell>
              <TableCell className="text-muted-foreground text-xs">{row.updated_at ? new Date(row.updated_at).toLocaleString() : "—"}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <KeyRoundIcon className="size-4" /> {swt("interface.m2895")}</CardTitle>
        <CardDescription>{swt("interface.m2937")}</CardDescription>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
