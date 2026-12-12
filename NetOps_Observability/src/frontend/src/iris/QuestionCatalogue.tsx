// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// QuestionCatalogue.tsx — "See what you can ask": the TYPES of question Iris
// answers, two to five example phrasings each, opened from the empty Iris
// panel and from Help. The content is questionCatalogue.ts (every phrasing
// checked against the router that answers it); this is only its rendering.
//
// A complete question is asked on click. A question with a part to fill in
// (<device>) is put in the question box with that part selected, so typing
// the device name replaces it — never sent with the placeholder in it.

import { useEffect, useRef } from "react";
import Icon from "../components/Icon";
import { catalogueFor, isTemplate } from "./questionCatalogue";

export interface QuestionCatalogueProps {
  /** The caller holds ai.nlquery (data questions are listed only then). */
  nlquery: boolean;
  /** A complete question was picked: ask it. */
  onAsk: (question: string) => void;
  /** A question with a part to fill in was picked: put it in the box. */
  onFill: (question: string) => void;
  onClose: () => void;
}

/** Renders "<device>" as a visible slot so the operator sees what to supply. */
function Phrase({ text }: { text: string }) {
  const parts = text.split(/(<[^<>]+>)/);
  return (
    <>
      {parts.map((p, i) => (/^<[^<>]+>$/.test(p)
        ? <span key={i} className="iq-slot">{p.slice(1, -1)}</span>
        : <span key={i}>{p}</span>))}
    </>
  );
}

export default function QuestionCatalogue({ nlquery, onAsk, onFill, onClose }: QuestionCatalogueProps) {
  const groups = catalogueFor({ nlquery });
  const headingRef = useRef<HTMLHeadingElement>(null);
  // Focus the heading on open so a keyboard or screen-reader user starts at
  // the top of the catalogue rather than wherever the opening button was.
  useEffect(() => { headingRef.current?.focus(); }, []);

  return (
    <section className="iq-catalogue" aria-labelledby="iq-title" data-testid="iris-question-catalogue"
      onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } }}>
      <div className="iq-head">
        <h2 id="iq-title" className="iq-title" tabIndex={-1} ref={headingRef}>What you can ask Iris</h2>
        <button type="button" className="iq-back" onClick={onClose}>
          <Icon name="chevron-left" size={16} /> Back to chat
        </button>
      </div>
      <p className="iq-intro">
        These are examples of each kind of question. Ask in your own words — if Iris can't answer
        something, it says so. Pick a question to ask it; one with a <span className="iq-slot">device</span> slot
        goes into the question box for you to finish.
      </p>
      <div className="iq-groups">
        {groups.map((g) => (
          <section key={g.id} className="iq-group" aria-labelledby={`iq-g-${g.id}`}>
            <h3 id={`iq-g-${g.id}`} className="iq-group-title">
              <span className="iq-group-icon" aria-hidden="true"><Icon name={g.icon} size={16} /></span>
              {g.title}
            </h3>
            <p className="iq-group-blurb">{g.blurb}</p>
            <ul className="iq-list">
              {g.questions.map((q) => {
                const fill = isTemplate(q.text);
                return (
                  <li key={q.text}>
                    <button
                      type="button"
                      className={`iq-q${fill ? " iq-q-fill" : ""}`}
                      onClick={() => (fill ? onFill(q.text) : onAsk(q.text))}
                      aria-label={fill ? `${q.text.replace(/[<>]/g, "")} — put in the question box to finish` : `Ask: ${q.text}`}
                    >
                      <span className="iq-q-text"><Phrase text={q.text} /></span>
                      <Icon name={fill ? "edit" : "arrow-up-right"} size={14} />
                    </button>
                  </li>
                );
              })}
            </ul>
          </section>
        ))}
      </div>
      {!nlquery && (
        <p className="iq-note">
          Questions about device metrics, BGP state, flows by device and changes need the
          natural-language questions feature in your licence, so they are not listed here.
        </p>
      )}
      <p className="iq-note">Type <kbd>/</kbd> in the question box for quick commands.</p>
    </section>
  );
}
