CREATE TABLE pass_android_release_notice (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    version   TEXT    NOT NULL
);
