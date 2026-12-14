import "./styles.css";
import { EchoBrowserController } from "./app";

const root = document.getElementById("app");
if (root) {
  const controller = new EchoBrowserController(root);
  void controller.mount();
}
