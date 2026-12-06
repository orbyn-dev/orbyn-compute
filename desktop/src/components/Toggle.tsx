export function Toggle({
  label,
  on,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  on: boolean;
  checked?: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
}) {
  const isChecked = checked ?? on;
  return (
    <button
      type="button"
      role="switch"
      aria-checked={isChecked}
      aria-label={label}
      className={on ? "tgl on" : "tgl"}
      disabled={disabled}
      onClick={() => onChange(!isChecked)}
    />
  );
}
