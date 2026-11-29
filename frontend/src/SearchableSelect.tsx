import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { Check, ChevronDown, Search, X } from 'lucide-react';

export interface SelectOption {
  value: string;
  label: string;
  detail?: string;
  searchText?: string;
  group?: string;
}

/** Multi-token case-insensitive filter across option label, detail, value, and extra searchText. */
export function filterSelectOptions(options: readonly SelectOption[], query: string): SelectOption[] {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [...options];
  return options.filter(opt => {
    const haystack = [opt.label, opt.detail, opt.value, opt.searchText].filter(Boolean).join(' ').toLowerCase();
    return tokens.every(token => haystack.includes(token));
  });
}

export function SearchableSelect({
  value,
  onChange,
  options,
  placeholder = 'Select…',
  searchPlaceholder = 'Search by name, BSSID, channel…',
  emptyOptionLabel,
  emptyMessage = 'No matching options',
  disabled = false,
  ariaLabel,
  className = '',
}: {
  value: string;
  onChange: (value: string) => void;
  options: readonly SelectOption[];
  placeholder?: string;
  searchPlaceholder?: string;
  emptyOptionLabel?: string;
  emptyMessage?: string;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [highlighted, setHighlighted] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listboxId = useId();

  const selectedOption = useMemo(
    () => options.find(opt => opt.value === value),
    [options, value],
  );
  const filtered = useMemo(
    () => filterSelectOptions(options, query),
    [options, query],
  );

  // Build flat interactive list for keyboard navigation, keeping optional empty entry first.
  const selectableItems = useMemo(() => {
    const items: SelectOption[] = [];
    if (emptyOptionLabel && !query.trim()) {
      items.push({ value: '', label: emptyOptionLabel });
    }
    items.push(...filtered);
    return items;
  }, [emptyOptionLabel, filtered, query]);

  const grouped = useMemo(() => {
    const map = new Map<string, SelectOption[]>();
    for (const opt of filtered) {
      const key = opt.group ?? '';
      const list = map.get(key);
      if (list) list.push(opt);
      else map.set(key, [opt]);
    }
    return [...map.entries()];
  }, [filtered]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', onPointerDown);
    return () => document.removeEventListener('mousedown', onPointerDown);
  }, [open]);

  useEffect(() => {
    if (open) {
      setHighlighted(0);
      window.setTimeout(() => searchRef.current?.focus({ preventScroll: true }), 0);
    } else {
      setQuery('');
    }
  }, [open]);

  function choose(nextValue: string) {
    onChange(nextValue);
    setOpen(false);
    triggerRef.current?.focus({ preventScroll: true });
  }

  function onMenuKeyDown(event: React.KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      setOpen(false);
      triggerRef.current?.focus({ preventScroll: true });
    } else if (event.key === 'ArrowDown') {
      event.preventDefault();
      setHighlighted(index => Math.min(selectableItems.length - 1, index + 1));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setHighlighted(index => Math.max(0, index - 1));
    } else if (event.key === 'Enter' && selectableItems.length > 0) {
      event.preventDefault();
      const picked = selectableItems[Math.min(highlighted, selectableItems.length - 1)];
      if (picked) choose(picked.value);
    }
  }

  const displayText = selectedOption?.label ?? (value ? value : emptyOptionLabel || placeholder);
  const isPlaceholder = !selectedOption && !value;
  const showClear = Boolean(value && emptyOptionLabel && !disabled);
  let itemCursor = emptyOptionLabel && !query.trim() ? 1 : 0;

  return (
    <div ref={rootRef} className={`combo ${open ? 'open' : ''} ${className}`}>
      <div className={`combo-control ${showClear ? 'clearable' : ''}`}>
        <button
          ref={triggerRef}
          type="button"
          className="combo-trigger"
          disabled={disabled}
          aria-haspopup="listbox"
          aria-expanded={open}
          aria-controls={listboxId}
          aria-label={ariaLabel}
          onClick={() => !disabled && setOpen(prev => !prev)}
        >
          <span className={isPlaceholder ? 'combo-placeholder' : 'combo-value'}>
            {displayText}
          </span>
          <ChevronDown size={14} className="combo-chevron" aria-hidden="true" />
        </button>
        {showClear && (
          <button
            type="button"
            className="combo-clear"
            aria-label="Clear selection"
            title="Clear selection"
            onClick={() => onChange('')}
          >
            <X size={13} />
          </button>
        )}
      </div>

      <div className="combo-menu" hidden={!open} onKeyDown={onMenuKeyDown}>
        <div className="combo-search">
          <Search size={13} aria-hidden="true" />
          <input
            ref={searchRef}
            type="text"
            value={query}
            onChange={event => {
              setQuery(event.target.value);
              setHighlighted(0);
            }}
            placeholder={searchPlaceholder}
            aria-label={searchPlaceholder}
          />
          {query && (
            <button
              type="button"
              className="combo-clear-query"
              aria-label="Clear search"
              onClick={() => {
                setQuery('');
                searchRef.current?.focus({ preventScroll: true });
              }}
            >
              <X size={12} />
            </button>
          )}
          {options.length > 0 && (
            <span className="combo-count mono">
              {query.trim() ? `${filtered.length}/${options.length}` : options.length}
            </span>
          )}
        </div>

        <div id={listboxId} role="listbox" className="combo-list">
          {emptyOptionLabel && !query.trim() && (
            <button
              type="button"
              role="option"
              aria-selected={value === ''}
              className={`combo-option ${value === '' ? 'selected' : ''} ${highlighted === 0 ? 'highlighted' : ''}`}
              onClick={() => choose('')}
            >
              <span className="combo-option-main">
                <span className="combo-option-label">{emptyOptionLabel}</span>
              </span>
              {value === '' && <Check size={13} className="combo-check" aria-hidden="true" />}
            </button>
          )}

          {filtered.length === 0 ? (
            <div className="combo-empty">{emptyMessage}</div>
          ) : (
            grouped.map(([groupName, groupOptions]) => (
              <div key={groupName || '_all'} className="combo-group" data-group={groupName || undefined}>
                {groupName && <div className="combo-group-label">{groupName}</div>}
                {groupOptions.map(opt => {
                  const idx = itemCursor++;
                  const isSelected = opt.value === value;
                  return (
                    <button
                      type="button"
                      key={opt.value}
                      role="option"
                      aria-selected={isSelected}
                      className={`combo-option ${isSelected ? 'selected' : ''} ${highlighted === idx ? 'highlighted' : ''}`}
                      onClick={() => choose(opt.value)}
                    >
                      <span className="combo-option-main">
                        <span className="combo-option-label">{opt.label}</span>
                        {opt.detail && <span className="combo-option-detail mono">{opt.detail}</span>}
                      </span>
                      {isSelected && <Check size={13} className="combo-check" aria-hidden="true" />}
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
