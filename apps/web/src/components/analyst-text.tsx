import type { ReactNode } from "react";

/**
 * Shows the text of a language model. Only headings, lists, tables, bold and code are formatted.
 * Links, images and HTML stay plain text, so an answer cannot load or link to anything.
 */
export function AnalystText({ text, onCite }: { text: string; onCite: (id: string) => void }) {
  const blocks: ReactNode[] = [];
  let items: ReactNode[] = [];
  let code: string[] | null = null;
  let rows: string[][] = [];
  const flush = () => {
    if (rows.length)
      blocks.push(
        <div key={blocks.length} className="overflow-x-auto rounded-md border">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b">
                {rows[0].map((cell, i) => (
                  <th key={i} scope="col" className="px-3 py-2 font-medium">
                    {inline(cell, onCite)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.slice(1).map((row, i) => (
                <tr key={i} className="border-b align-top last:border-b-0">
                  {row.map((cell, j) => (
                    <td key={j} className="px-3 py-2">
                      {inline(cell, onCite)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
    rows = [];
    if (items.length)
      blocks.push(
        <ul key={blocks.length} className="list-disc space-y-1 pl-5">
          {items}
        </ul>,
      );
    items = [];
  };
  const endCode = () => {
    if (code)
      blocks.push(
        <pre key={blocks.length} className="overflow-x-auto rounded-md border p-3 font-mono text-xs">
          {code.join("\n")}
        </pre>,
      );
    code = null;
  };
  for (const line of text.split("\n")) {
    if (line.trim().startsWith("```")) {
      flush();
      if (code) endCode();
      else code = [];
    } else if (code) {
      code.push(line);
    } else if (/^\s*\|.*\|\s*$/.test(line)) {
      if (items.length) flush();
      const cells = line.trim().slice(1, -1).split("|");
      // The line under the header holds only dashes.
      if (!cells.every((c) => /^\s*:?-+:?\s*$/.test(c))) rows.push(cells.map((c) => c.trim()));
    } else {
      if (rows.length) flush();
      const heading = /^#{1,6}\s+(.*)/.exec(line);
      const item = /^\s*(?:[-*•]|(\d+)[.)])\s+(.*)/.exec(line);
      if (item) {
        items.push(
          <li key={items.length} className={item[1] ? "list-none" : undefined}>
            {item[1] ? <span className="tnum -ml-5 inline-block w-5">{item[1]}.</span> : null}
            {inline(item[2], onCite)}
          </li>,
        );
      } else {
        flush();
        if (heading)
          blocks.push(
            <h4 key={blocks.length} className="pt-1 font-medium">
              {inline(heading[1], onCite)}
            </h4>,
          );
        else if (line.trim()) blocks.push(<p key={blocks.length}>{inline(line, onCite)}</p>);
      }
    }
  }
  flush();
  endCode();
  return <div className="max-w-prose space-y-2 text-sm leading-relaxed break-words">{blocks}</div>;
}

function inline(text: string, onCite: (id: string) => void): ReactNode[] {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`|\bE\d{1,3}\b)/g).map((part, i) => {
    if (part.startsWith("**") && part.length > 4)
      return (
        <strong key={i} className="font-medium">
          {part.slice(2, -2)}
        </strong>
      );
    if (part.startsWith("`") && part.length > 2)
      return (
        <code key={i} className="font-mono text-xs">
          {part.slice(1, -1)}
        </code>
      );
    if (/^E\d{1,3}$/.test(part))
      return (
        <button
          key={i}
          type="button"
          onClick={() => onCite(part)}
          className="font-mono text-xs text-signal hover:underline"
        >
          {part}
        </button>
      );
    return part;
  });
}
