export declare class Redactor {
    private readonly forms;
    register(...secrets: (string | undefined)[]): void;
    text(value: string): string;
    value(data: unknown): unknown;
    byteStream(): {
        push: (bytes: Buffer) => Buffer;
        end: () => Buffer;
    };
}
