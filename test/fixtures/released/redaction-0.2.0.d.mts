export declare const secretsNotice = "Secrets the cluster returned are hidden as [REDACTED]. Set showSecrets: true on the profile or KUBERNETES_AXI_SHOW_SECRETS=1 to show them.";
/** Native stderr followed by the notice on its own line. */
export declare const withNotice: (stderr: string) => string;
/** Cuts text to at most limit characters without splitting a marker. */
export declare function clip(text: string, limit: number): string;
export declare class Redactor {
    private readonly minEncoded;
    private readonly forms;
    /** Shows credential-named fields and storage keys the cluster returned. The tool's own credentials stay hidden. */
    show: boolean;
    /** Set once a value the cluster returned was hidden only because show is off. */
    vendorHidden: boolean;
    /** Base64 forms of values shorter than minEncoded bytes are not registered. */
    constructor(minEncoded?: number);
    /** A copy with the switch on that hides the same secrets and every one registered on it later. */
    extended(minEncoded: number): Redactor;
    register(...secrets: (string | undefined)[]): void;
    /** Finds every form on the original text first, so overlapping forms leave no part visible. */
    private own;
    private hidden;
    /** A credential-named YAML field hides its value and every line indented under it, such as a block scalar. */
    private yaml;
    /** Previews and journals pass hide, which keeps every rule on and never raises the notice. */
    text(value: string, hide?: boolean): string;
    value(data: unknown, hide?: boolean): unknown;
    byteStream(): {
        push: (bytes: Buffer) => Buffer;
        end: () => Buffer;
    };
}
