import { mount } from "svelte";
import "./app.css";
import TrayApp from "./TrayApp.svelte";

mount(TrayApp, { target: document.getElementById("app")! });
