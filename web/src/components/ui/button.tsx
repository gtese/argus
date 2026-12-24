import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import type { ButtonHTMLAttributes } from "react";
import { cn } from "../../lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--security-focus)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--bg)] disabled:pointer-events-none disabled:opacity-50 [&>svg]:size-4",
  {
    variants: {
      variant: {
        default:
          "bg-[var(--security-primary)] text-[var(--security-primary-ink)] shadow-sm hover:bg-[var(--security-primary-strong)]",
        secondary:
          "border border-[var(--line-strong)] bg-[var(--surface-raised)] text-[var(--text)] shadow-sm hover:bg-[var(--surface-soft)]",
        outline:
          "border border-[var(--line-strong)] bg-transparent text-[var(--text)] hover:bg-[var(--surface-soft)]",
        ghost:
          "text-[var(--muted-strong)] hover:bg-[var(--surface-soft)] hover:text-[var(--text)]",
        destructive:
          "bg-[var(--security-danger)] text-white shadow-sm hover:brightness-95"
      },
      size: {
        default: "h-9 px-4 py-2",
        sm: "h-8 rounded-md px-3 text-xs",
        lg: "h-11 rounded-xl px-6",
        icon: "h-9 w-9 px-0"
      }
    },
    defaultVariants: {
      variant: "default",
      size: "default"
    }
  }
);

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export function Button({
  asChild = false,
  className,
  size,
  variant,
  ...props
}: ButtonProps) {
  const Comp = asChild ? Slot : "button";
  return (
    <Comp
      className={cn(buttonVariants({ size, variant }), className)}
      {...props}
    />
  );
}

export { buttonVariants };
