package main

// Linux uses the wall-clock gap in linkWatch.
func resumeEvents() (<-chan struct{}, func()) { return nil, func() {} }
