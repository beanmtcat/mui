import { memo, useCallback, useEffect, useRef, useState } from "react";

export type GroupFilterOption = {
  value: string;
  label: string;
};

export type RegionFilterOption = {
  code: string;
  count: number;
};

function SearchIcon() {
  return (
    <svg
      width="13"
      height="13"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
  );
}

export const StatusFilters = memo(function StatusFilters({
  groupOptions,
  groupFilter,
  onGroupChange,
  regionOptions,
  countryFilter,
  onCountryChange,
  search,
  onSearchChange,
}: {
  groupOptions: GroupFilterOption[];
  groupFilter: string;
  onGroupChange: (next: string) => void;
  regionOptions: RegionFilterOption[];
  countryFilter: string;
  onCountryChange: (next: string) => void;
  search: string;
  onSearchChange: (next: string) => void;
}) {
  const [searchOpen, setSearchOpen] = useState(false);
  const [groupFade, setGroupFade] = useState({ left: false, right: false });
  const [countryFade, setCountryFade] = useState({ left: false, right: false });
  const inputRef = useRef<HTMLInputElement>(null);
  const groupScrollRef = useRef<HTMLDivElement>(null);
  const countryScrollRef = useRef<HTMLDivElement>(null);
  const isSearchExpanded = searchOpen || Boolean(search);

  const syncScrollFades = useCallback(() => {
    const measure = (el: HTMLDivElement | null) => {
      if (!el || el.clientWidth <= 0) return { left: false, right: false };
      const maxScroll = el.scrollWidth - el.clientWidth;
      if (maxScroll <= 2) return { left: false, right: false };
      return {
        left: el.scrollLeft > 2,
        right: el.scrollLeft < maxScroll - 2,
      };
    };
    const nextGroup = measure(groupScrollRef.current);
    setGroupFade((prev) =>
      prev.left === nextGroup.left && prev.right === nextGroup.right ? prev : nextGroup,
    );
    const nextCountry = measure(countryScrollRef.current);
    setCountryFade((prev) =>
      prev.left === nextCountry.left && prev.right === nextCountry.right ? prev : nextCountry,
    );
  }, []);

  useEffect(() => {
    syncScrollFades();
    const raf = window.requestAnimationFrame(syncScrollFades);
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", syncScrollFades);
      return () => {
        window.cancelAnimationFrame(raf);
        window.removeEventListener("resize", syncScrollFades);
      };
    }
    const observer = new ResizeObserver(syncScrollFades);
    if (groupScrollRef.current) observer.observe(groupScrollRef.current);
    if (countryScrollRef.current) observer.observe(countryScrollRef.current);
    return () => {
      window.cancelAnimationFrame(raf);
      observer.disconnect();
    };
  }, [groupOptions, regionOptions, isSearchExpanded, syncScrollFades]);

  useEffect(() => {
    if (!searchOpen) return;
    const frame = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, [searchOpen]);

  return (
    <div className="nocFilterBar" data-search-open={isSearchExpanded ? "true" : "false"}>
      <div className="nocFilterScroll">
        <div
          className="nocFilterFadeWrap is-groups"
          data-fade-left={groupFade.left ? "true" : "false"}
          data-fade-right={groupFade.right ? "true" : "false"}
        >
          <div ref={groupScrollRef} className="nocGroupScroll" onScroll={syncScrollFades}>
            <div className="nocGroupTabs" role="tablist" aria-label="服务器分组筛选">
              <button
                type="button"
                role="tab"
                className={`nocGroupTab${groupFilter === "" ? " is-active" : ""}`}
                aria-selected={groupFilter === ""}
                onClick={() => onGroupChange("")}
              >
                全部
              </button>
              {groupOptions.map((opt) => {
                const active = groupFilter === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="tab"
                    className={`nocGroupTab${active ? " is-active" : ""}`}
                    aria-selected={active}
                    onClick={() => onGroupChange(active ? "" : opt.value)}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {regionOptions.length > 0 && (
          <>
            <span className="nocFilterSep" aria-hidden="true" />
            <div
              className="nocFilterFadeWrap is-countries"
              data-fade-left={countryFade.left ? "true" : "false"}
              data-fade-right={countryFade.right ? "true" : "false"}
            >
              <div ref={countryScrollRef} className="nocCountryScroll" onScroll={syncScrollFades}>
                <div className="nocCountryPills monTabular" role="tablist" aria-label="国家与地区筛选">
                  {regionOptions.map((region) => {
                    const active = countryFilter === region.code;
                    return (
                      <button
                        key={region.code}
                        type="button"
                        role="tab"
                        className={`nocCountryPill${active ? " is-active" : ""}`}
                        aria-selected={active}
                        onClick={() => onCountryChange(active ? "" : region.code)}
                      >
                        <span>{region.code}</span>
                        <span className="nocCountryCount">{region.count}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      <div className="nocFilterRight">
        <button
          type="button"
          className="nocSearchTrigger"
          aria-label="展开搜索"
          aria-expanded={isSearchExpanded}
          onClick={() => setSearchOpen(true)}
        >
          <SearchIcon />
        </button>

        <label className="nocSearchBox" data-has-value={search ? "true" : "false"}>
          <SearchIcon />
          <input
            ref={inputRef}
            type="search"
            className="nocSearchInput"
            placeholder="搜索节点…"
            aria-label="搜索节点"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                onSearchChange("");
                setSearchOpen(false);
                inputRef.current?.blur();
              }
            }}
            onBlur={() => {
              if (!search) {
                setSearchOpen(false);
              }
            }}
          />
          <button
            type="button"
            className="nocSearchClear"
            aria-label={search ? "清空搜索" : "收起搜索"}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => {
              onSearchChange("");
              setSearchOpen(false);
              inputRef.current?.blur();
            }}
          >
            ×
          </button>
        </label>
      </div>
    </div>
  );
});
